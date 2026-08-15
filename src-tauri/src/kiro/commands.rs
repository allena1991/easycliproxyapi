use super::*;
use chrono::Utc;

/// A file that looks like a Kiro token but cannot be imported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KiroCredentialWarning {
    pub(crate) path: String,
    pub(crate) reason: KiroCredentialProblem,
}

/// What the Kiro panel needs to render, without any token material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KiroCredentialDetection {
    pub(crate) cache_directory: String,
    pub(crate) core_support: KiroCoreSupport,
    pub(crate) credentials: Vec<KiroCredentialSummary>,
    pub(crate) warnings: Vec<KiroCredentialWarning>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KiroImportResult {
    pub(crate) file_name: String,
    pub(crate) email: String,
}

/// Lists the Kiro credentials the local Kiro IDE or Kiro CLI has written.
///
/// The credential reads and the core binary probe are filesystem work, so they run on the blocking
/// pool instead of an async runtime worker.
#[tauri::command]
pub(crate) async fn detect_kiro_credentials(
    app: tauri::AppHandle,
) -> Result<KiroCredentialDetection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let home = kiro_home_dir(&app)?;
        Ok(inspect_kiro_credentials(&home, detect_kiro_core_support()))
    })
    .await
    .map_err(|error| format!("Kiro 凭证检测后台任务失败: {error}"))?
}

/// Copies one Kiro credential into the core auth directory through the management API, so the
/// core validates and hot-reloads it the same way it does for any other credential.
#[tauri::command]
pub(crate) async fn import_kiro_credential(
    app: tauri::AppHandle,
    gui_config_state: tauri::State<'_, GuiConfigState>,
    path: String,
) -> Result<KiroImportResult, String> {
    let home = kiro_home_dir(&app)?;
    let config = gui_config_state.snapshot()?;
    let path = resolve_kiro_credential_path(&home, &path)?;
    let token = read_kiro_token_file(&home, &path).map_err(|error| error.to_string())?;
    let file_name = kiro_auth_file_name(&token);
    let payload = serde_json::to_vec_pretty(&build_kiro_auth_file(&token, Utc::now()))
        .map_err(|error| format!("生成 Kiro 认证文件失败: {error}"))?;
    upload_auth_file_bytes(&config, &file_name, payload).await?;
    Ok(KiroImportResult {
        email: kiro_credential_email(&token),
        file_name,
    })
}

pub(crate) fn inspect_kiro_credentials(
    home: &Path,
    core_support: KiroCoreSupport,
) -> KiroCredentialDetection {
    let now = Utc::now();
    let mut credentials: Vec<KiroCredentialSummary> = Vec::new();
    let mut warnings = Vec::new();
    for (path, source) in discover_kiro_credential_files(home) {
        match read_kiro_token_file(home, &path) {
            Ok(token) => {
                let summary = summarize_kiro_credential(&path, source, &token, now);
                // Several files can describe the same account. They would overwrite each other on
                // import, so only the first, the shared session token, is offered.
                if credentials
                    .iter()
                    .any(|existing| existing.file_name == summary.file_name)
                {
                    warnings.push(KiroCredentialWarning {
                        path: path_to_string(&path),
                        reason: KiroCredentialProblem::DuplicateAccount,
                    });
                } else {
                    credentials.push(summary);
                }
            }
            Err(error) => warnings.push(KiroCredentialWarning {
                path: path_to_string(&path),
                reason: error.reason,
            }),
        }
    }
    KiroCredentialDetection {
        cache_directory: path_to_string(&kiro_sso_cache_dir(home)),
        core_support,
        credentials,
        warnings,
    }
}

fn kiro_home_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .home_dir()
        .map_err(|error| format!("无法获取用户目录: {error}"))
}

/// Confines imports to Kiro token files inside the AWS SSO cache directory, so the web view cannot
/// use this command to read arbitrary files.
pub(crate) fn resolve_kiro_credential_path(
    home: &Path,
    requested: &str,
) -> Result<PathBuf, String> {
    let requested = requested.trim();
    if requested.is_empty() {
        return Err("Kiro 凭证路径为空".to_string());
    }
    let cache_dir = kiro_sso_cache_dir(home);
    let canonical_cache = fs::canonicalize(&cache_dir).map_err(|error| {
        format!(
            "读取 AWS SSO 缓存目录失败 {}: {error}",
            path_to_string(&cache_dir)
        )
    })?;
    let candidate = fs::canonicalize(Path::new(requested))
        .map_err(|error| format!("读取 Kiro 凭证失败 {requested}: {error}"))?;
    if !is_confined_kiro_credential(&candidate, &canonical_cache) {
        return Err(format!(
            "Kiro 凭证必须是位于 {} 目录中的 kiro*.json 文件",
            path_to_string(&canonical_cache)
        ));
    }
    Ok(candidate)
}

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};

/// Relative location of the AWS SSO cache directory that Kiro shares with the AWS toolchain.
const SSO_CACHE_RELATIVE_DIR: [&str; 3] = [".aws", "sso", "cache"];
/// Token file written by the Kiro IDE and by `kiro-cli login`.
pub(crate) const KIRO_SESSION_TOKEN_FILE: &str = "kiro-auth-token.json";
/// Auth file prefix used by the core for Kiro credentials.
const KIRO_AUTH_FILE_PREFIX: &str = "kiro";
/// Region assumed when a token does not carry one.
const DEFAULT_KIRO_REGION: &str = "us-east-1";
/// Upper bound for a credential file, which is a small JSON document.
const MAX_TOKEN_FILE_BYTES: u64 = 256 * 1024;
/// Upper bound for the account segment of a generated auth file name.
const MAX_ACCOUNT_SEGMENT_CHARS: usize = 64;

/// Which on-disk file a discovered credential came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum KiroCredentialSource {
    /// The shared session token, written by whichever Kiro surface signed in last.
    Session,
    /// An additional Kiro token left in the AWS SSO cache directory.
    Cache,
}

/// Why a file that looks like a Kiro token cannot be imported. The reason travels to the web
/// view instead of a message so the panel can phrase it in the active language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum KiroCredentialProblem {
    /// The file could not be read.
    Unreadable,
    /// The file is far larger than a token document.
    TooLarge,
    /// The file is not the JSON a Kiro token is written as.
    Unparsable,
    /// The token lacks the access or refresh token the core needs.
    MissingTokens,
    /// Another file already describes the same account, so importing this one changes nothing.
    DuplicateAccount,
}

/// A failure to read one credential, carrying both a machine-readable reason and a message with
/// the path and underlying cause for error surfaces that show text.
#[derive(Clone, Debug)]
pub(crate) struct KiroCredentialError {
    pub(crate) reason: KiroCredentialProblem,
    message: String,
}

impl std::fmt::Display for KiroCredentialError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Sign-in method behind a Kiro credential.
///
/// The variants and the strings [`KiroAuthMethod::as_core_value`] produces match the vocabulary
/// the core's own Kiro importer accepts, including `imported` for tokens it cannot classify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KiroAuthMethod {
    /// IAM Identity Center (enterprise), which also needs a device registration.
    IdentityCenter,
    /// AWS Builder ID.
    BuilderId,
    /// Social sign-in without a more specific provider.
    Social,
    Google,
    GitHub,
    /// Method could not be determined from the token file.
    Imported,
}

impl KiroAuthMethod {
    pub(crate) fn as_core_value(self) -> &'static str {
        match self {
            Self::IdentityCenter => "idc",
            Self::BuilderId => "builder-id",
            Self::Social => "social",
            Self::Google => "google",
            Self::GitHub => "github",
            Self::Imported => "imported",
        }
    }

    /// Normalizes the `authMethod` field. Kiro writes variants such as `IdC` and `builderId`,
    /// and enterprise tokens omit it entirely while carrying Identity Center markers.
    fn normalize(raw: &str, has_identity_center_markers: bool) -> Self {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "idc" => Self::IdentityCenter,
            "builder-id" | "builderid" | "aws" => Self::BuilderId,
            "social" => Self::Social,
            "google" => Self::Google,
            "github" => Self::GitHub,
            _ if has_identity_center_markers => Self::IdentityCenter,
            _ => Self::Imported,
        }
    }
}

/// A Kiro token file as written by the IDE or the CLI.
///
/// Kiro uses camelCase; the snake_case aliases accept files that were already normalized
/// by another tool so re-importing them stays lossless.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KiroTokenFile {
    #[serde(default, alias = "access_token")]
    pub(crate) access_token: String,
    #[serde(default, alias = "refresh_token")]
    pub(crate) refresh_token: String,
    #[serde(default, alias = "profile_arn")]
    pub(crate) profile_arn: String,
    #[serde(default, alias = "expires_at")]
    pub(crate) expires_at: String,
    #[serde(default, alias = "auth_method")]
    pub(crate) auth_method: String,
    #[serde(default)]
    pub(crate) provider: String,
    #[serde(default, alias = "client_id")]
    pub(crate) client_id: String,
    #[serde(default, alias = "client_secret")]
    pub(crate) client_secret: String,
    #[serde(default, alias = "client_id_hash")]
    pub(crate) client_id_hash: String,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default, alias = "start_url")]
    pub(crate) start_url: String,
    #[serde(default)]
    pub(crate) region: String,
}

/// Device registration that enterprise Kiro installs keep beside the token file.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KiroDeviceRegistration {
    #[serde(default, alias = "client_id")]
    client_id: String,
    #[serde(default, alias = "client_secret")]
    client_secret: String,
}

/// Non-secret description of a discovered credential, safe to send to the web view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KiroCredentialSummary {
    pub(crate) path: String,
    /// Name the credential will get inside the core auth directory.
    pub(crate) file_name: String,
    pub(crate) source: KiroCredentialSource,
    pub(crate) email: String,
    pub(crate) auth_method: String,
    pub(crate) provider: String,
    pub(crate) region: String,
    pub(crate) start_url: String,
    /// Expiry in RFC 3339, when the token recorded one this app could read.
    pub(crate) expires_at: Option<String>,
    /// Access token is past its expiry. Normal: the core refreshes it on first use.
    pub(crate) expired: bool,
    /// The token carries an expiry that could not be parsed, so `expired` says nothing.
    pub(crate) expiry_unknown: bool,
}

pub(crate) fn kiro_sso_cache_dir(home: &Path) -> PathBuf {
    SSO_CACHE_RELATIVE_DIR
        .iter()
        .fold(home.to_path_buf(), |path, segment| path.join(segment))
}

/// Lists candidate Kiro token files, shared session token first.
///
/// Device registrations live in the same directory under a `{clientIdHash}.json` name, so the
/// `kiro` prefix is what separates tokens from them. Entries are resolved and kept only when they
/// stay inside the cache directory, which matches what [`is_confined_kiro_credential`] allows on
/// import, so the panel never offers a row that cannot be imported.
pub(crate) fn discover_kiro_credential_files(home: &Path) -> Vec<(PathBuf, KiroCredentialSource)> {
    let cache_dir = kiro_sso_cache_dir(home);
    let Ok(canonical_cache) = fs::canonicalize(&cache_dir) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&cache_dir) else {
        return Vec::new();
    };

    let mut files: Vec<(PathBuf, KiroCredentialSource)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with(KIRO_AUTH_FILE_PREFIX) || !name.ends_with(".json") {
            continue;
        }
        let Ok(path) = fs::canonicalize(entry.path()) else {
            continue;
        };
        if !is_confined_kiro_credential(&path, &canonical_cache) {
            continue;
        }
        let source = if name == KIRO_SESSION_TOKEN_FILE {
            KiroCredentialSource::Session
        } else {
            KiroCredentialSource::Cache
        };
        files.push((path, source));
    }

    // Session token first, then a stable alphabetical order.
    files.sort_by(|(left_path, left_source), (right_path, right_source)| {
        let session_first = matches!(right_source, KiroCredentialSource::Session)
            .cmp(&matches!(left_source, KiroCredentialSource::Session));
        session_first.then_with(|| left_path.file_name().cmp(&right_path.file_name()))
    });
    files
}

/// Whether a resolved path is a regular Kiro token file sitting directly in the cache directory.
///
/// The check runs on canonical paths, so symlinks and `..` segments are already resolved, and the
/// regular-file requirement keeps a FIFO named `kiro-*.json` from blocking a read forever.
pub(crate) fn is_confined_kiro_credential(canonical_path: &Path, canonical_cache: &Path) -> bool {
    if canonical_path.parent() != Some(canonical_cache) {
        return false;
    }
    let name = canonical_path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !name.starts_with(KIRO_AUTH_FILE_PREFIX) || !name.ends_with(".json") {
        return false;
    }
    fs::metadata(canonical_path).is_ok_and(|metadata| metadata.is_file())
}

/// Reads and validates a Kiro token file, filling in the enterprise device registration.
pub(crate) fn read_kiro_token_file(
    home: &Path,
    path: &Path,
) -> Result<KiroTokenFile, KiroCredentialError> {
    let display = path_to_string(path);
    let metadata = fs::metadata(path).map_err(|error| KiroCredentialError {
        reason: KiroCredentialProblem::Unreadable,
        message: format!("读取 Kiro 凭证失败 {display}: {error}"),
    })?;
    if metadata.len() > MAX_TOKEN_FILE_BYTES {
        return Err(KiroCredentialError {
            reason: KiroCredentialProblem::TooLarge,
            message: format!("Kiro 凭证文件过大: {display}"),
        });
    }
    let contents = fs::read_to_string(path).map_err(|error| KiroCredentialError {
        reason: KiroCredentialProblem::Unreadable,
        message: format!("读取 Kiro 凭证失败 {display}: {error}"),
    })?;
    let mut token: KiroTokenFile =
        serde_json::from_str(&contents).map_err(|error| KiroCredentialError {
            reason: KiroCredentialProblem::Unparsable,
            message: format!("解析 Kiro 凭证失败 {display}: {error}"),
        })?;
    // Without both tokens the core cannot serve or renew the credential, so importing one would
    // only produce a dead auth file.
    if token.access_token.trim().is_empty() || token.refresh_token.trim().is_empty() {
        return Err(KiroCredentialError {
            reason: KiroCredentialProblem::MissingTokens,
            message: format!("Kiro 凭证缺少访问令牌或刷新令牌: {display}"),
        });
    }
    merge_device_registration(home, &mut token);
    Ok(token)
}

/// Enterprise Identity Center tokens carry only a `clientIdHash`; the matching client credentials
/// sit in `~/.aws/sso/cache/{clientIdHash}.json`. Both the id and the secret are needed to renew,
/// so the registration is consulted whenever either is missing, and it only fills blanks. A
/// missing registration is not fatal: the credential still imports and the core reports the
/// failure when it tries to refresh.
fn merge_device_registration(home: &Path, token: &mut KiroTokenFile) {
    let hash = token.client_id_hash.trim();
    if hash.is_empty() || hash.contains('/') || hash.contains('\\') || hash.contains("..") {
        return;
    }
    if !token.client_id.trim().is_empty() && !token.client_secret.trim().is_empty() {
        return;
    }
    let path = kiro_sso_cache_dir(home).join(format!("{hash}.json"));
    let Ok(contents) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(registration) = serde_json::from_str::<KiroDeviceRegistration>(&contents) else {
        return;
    };
    if token.client_id.trim().is_empty() {
        token.client_id = registration.client_id;
    }
    if token.client_secret.trim().is_empty() {
        token.client_secret = registration.client_secret;
    }
}

/// Reads the `email` claim from an access token without verifying the signature. The claim is
/// only used to label and name the credential.
pub(crate) fn extract_email_from_jwt(access_token: &str) -> String {
    let Some(payload) = access_token.split('.').nth(1) else {
        return String::new();
    };
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')) else {
        return String::new();
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
        return String::new();
    };
    for claim in ["email", "preferred_username"] {
        if let Some(value) = claims.get(claim).and_then(|value| value.as_str()) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    String::new()
}

/// Reduces a value to the characters that are safe inside a file name.
fn sanitize_file_name_segment(value: &str) -> String {
    let mut sanitized = String::with_capacity(value.len());
    for character in value.trim().to_ascii_lowercase().chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
            sanitized.push(character);
        } else if !sanitized.ends_with('_') {
            sanitized.push('_');
        }
    }
    let sanitized = sanitized.trim_matches(|character| character == '_' || character == '.');
    let truncated: String = sanitized.chars().take(MAX_ACCOUNT_SEGMENT_CHARS).collect();
    // Trim again: cutting mid-name can expose a separator that Windows rejects in a file name.
    truncated
        .trim_matches(|character| character == '_' || character == '.')
        .to_string()
}

/// Account label for a credential: the token's own `email` field when present, otherwise the
/// `email` claim carried by the access token.
pub(crate) fn kiro_credential_email(token: &KiroTokenFile) -> String {
    let email = token.email.trim();
    if !email.is_empty() {
        return email.to_string();
    }
    extract_email_from_jwt(&token.access_token)
}

fn resolved_provider(token: &KiroTokenFile, method: KiroAuthMethod) -> String {
    let provider = token.provider.trim();
    if !provider.is_empty() {
        return provider.to_string();
    }
    match method {
        KiroAuthMethod::BuilderId => "AWS".to_string(),
        KiroAuthMethod::IdentityCenter => "IdC".to_string(),
        _ => "imported".to_string(),
    }
}

fn resolved_region(token: &KiroTokenFile) -> String {
    let region = token.region.trim();
    if region.is_empty() {
        DEFAULT_KIRO_REGION.to_string()
    } else {
        region.to_string()
    }
}

pub(crate) fn kiro_auth_method(token: &KiroTokenFile) -> KiroAuthMethod {
    let has_identity_center_markers =
        !token.client_id_hash.trim().is_empty() || !token.start_url.trim().is_empty();
    KiroAuthMethod::normalize(&token.auth_method, has_identity_center_markers)
}

/// Builds the auth file name for a credential.
///
/// Falls back to a truncated digest of the access token when no account label is available, so
/// repeated imports of the same credential overwrite instead of accumulating duplicates.
pub(crate) fn kiro_auth_file_name(token: &KiroTokenFile) -> String {
    let method = kiro_auth_method(token);
    let provider = sanitize_file_name_segment(&resolved_provider(token, method));
    let provider = if provider.is_empty() {
        method.as_core_value().to_string()
    } else {
        provider
    };
    let account = sanitize_file_name_segment(&kiro_credential_email(token));
    let account = if account.is_empty() {
        let digest = Sha256::digest(token.access_token.as_bytes());
        format!("account-{}", hex_prefix(&digest, 4))
    } else {
        account
    };
    format!("{KIRO_AUTH_FILE_PREFIX}-{provider}-{account}.json")
}

fn hex_prefix(bytes: &[u8], length: usize) -> String {
    bytes
        .iter()
        .take(length)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Renders the credential in the shape the core stores Kiro auth files in.
pub(crate) fn build_kiro_auth_file(token: &KiroTokenFile, now: DateTime<Utc>) -> serde_json::Value {
    let method = kiro_auth_method(token);
    let mut file = serde_json::Map::new();
    file.insert("type".to_string(), "kiro".into());
    file.insert("access_token".to_string(), token.access_token.trim().into());
    file.insert(
        "refresh_token".to_string(),
        token.refresh_token.trim().into(),
    );
    file.insert("auth_method".to_string(), method.as_core_value().into());
    file.insert(
        "provider".to_string(),
        resolved_provider(token, method).into(),
    );
    file.insert(
        "last_refresh".to_string(),
        now.to_rfc3339_opts(SecondsFormat::Secs, true).into(),
    );
    file.insert("region".to_string(), resolved_region(token).into());
    // Optional fields are omitted when blank rather than written as empty strings, so re-importing
    // a sparser token file cannot blank out values the core already holds under the same name.
    for (key, value) in [
        ("profile_arn", token.profile_arn.trim()),
        ("expires_at", token.expires_at.trim()),
        ("client_id", token.client_id.trim()),
        ("client_secret", token.client_secret.trim()),
        ("client_id_hash", token.client_id_hash.trim()),
        ("start_url", token.start_url.trim()),
    ] {
        if !value.is_empty() {
            file.insert(key.to_string(), value.into());
        }
    }
    let email = kiro_credential_email(token);
    if !email.is_empty() {
        file.insert("email".to_string(), email.into());
    }
    serde_json::Value::Object(file)
}

pub(crate) fn kiro_credential_expiry(token: &KiroTokenFile) -> Option<DateTime<Utc>> {
    let raw = token.expires_at.trim();
    if raw.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

pub(crate) fn summarize_kiro_credential(
    path: &Path,
    source: KiroCredentialSource,
    token: &KiroTokenFile,
    now: DateTime<Utc>,
) -> KiroCredentialSummary {
    let expiry = kiro_credential_expiry(token);
    let recorded_expiry = !token.expires_at.trim().is_empty();
    KiroCredentialSummary {
        path: path_to_string(path),
        file_name: kiro_auth_file_name(token),
        source,
        email: kiro_credential_email(token),
        auth_method: kiro_auth_method(token).as_core_value().to_string(),
        provider: resolved_provider(token, kiro_auth_method(token)),
        region: resolved_region(token),
        start_url: token.start_url.trim().to_string(),
        expires_at: expiry.map(|value| value.to_rfc3339_opts(SecondsFormat::Secs, true)),
        expired: expiry.is_some_and(|value| value <= now),
        expiry_unknown: recorded_expiry && expiry.is_none(),
    }
}

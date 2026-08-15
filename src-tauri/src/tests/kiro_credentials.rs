use super::support::*;
use super::*;
use chrono::{DateTime, Utc};

/// Access token whose payload carries `{"email":"dev@example.com"}`.
const TOKEN_WITH_EMAIL_CLAIM: &str = "header.eyJlbWFpbCI6ImRldkBleGFtcGxlLmNvbSJ9.signature";
/// Access token whose payload carries only `{"sub":"abc"}`.
const TOKEN_WITHOUT_EMAIL_CLAIM: &str = "header.eyJzdWIiOiJhYmMifQ.signature";
const REFRESH_TOKEN: &str = "refresh-value";

fn fixed_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-08-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn write_cache_file(home: &Path, name: &str, contents: &str) -> PathBuf {
    let cache_dir = kiro_sso_cache_dir(home);
    fs::create_dir_all(&cache_dir).unwrap();
    let path = cache_dir.join(name);
    fs::write(&path, contents).unwrap();
    fs::canonicalize(&path).unwrap()
}

fn social_token_json(email: &str) -> String {
    serde_json::json!({
        "accessToken": TOKEN_WITH_EMAIL_CLAIM,
        "refreshToken": REFRESH_TOKEN,
        "profileArn": "arn:aws:codewhisperer:us-east-1:000000000000:profile/ABCDEF",
        "expiresAt": "2026-08-15T13:00:00Z",
        "authMethod": "social",
        "provider": "Google",
        "email": email,
        "region": "us-east-1",
    })
    .to_string()
}

fn discovered_names(home: &Path) -> Vec<String> {
    discover_kiro_credential_files(home)
        .iter()
        .map(|(path, _)| path.file_name().unwrap().to_string_lossy().to_string())
        .collect()
}

#[test]
fn kiro_session_token_is_offered_before_other_cache_tokens() {
    let home = agent_test_home("kiro-discovery");
    write_cache_file(
        &home,
        "kiro-google-second.json",
        &social_token_json("b@x.io"),
    );
    write_cache_file(
        &home,
        "kiro-google-first.json",
        &social_token_json("a@x.io"),
    );
    write_cache_file(&home, KIRO_SESSION_TOKEN_FILE, &social_token_json("s@x.io"));
    // A device registration, not a token: it must not be mistaken for a credential.
    write_cache_file(
        &home,
        "9f8c7b6a5d4e3f2a1b0c.json",
        r#"{"clientId":"registered-client","clientSecret":"registered-secret"}"#,
    );

    let discovered = discover_kiro_credential_files(&home);
    let sources: Vec<KiroCredentialSource> = discovered.iter().map(|(_, source)| *source).collect();

    assert_eq!(
        discovered_names(&home),
        vec![
            KIRO_SESSION_TOKEN_FILE.to_string(),
            "kiro-google-first.json".to_string(),
            "kiro-google-second.json".to_string(),
        ]
    );
    assert_eq!(
        sources,
        vec![
            KiroCredentialSource::Session,
            KiroCredentialSource::Cache,
            KiroCredentialSource::Cache,
        ]
    );

    fs::remove_dir_all(&home).ok();
}

#[test]
fn social_kiro_token_becomes_a_complete_core_auth_file() {
    let home = agent_test_home("kiro-social-auth-file");
    let path = write_cache_file(&home, KIRO_SESSION_TOKEN_FILE, &social_token_json(""));

    let token = read_kiro_token_file(&home, &path).unwrap();
    let auth_file = build_kiro_auth_file(&token, fixed_now());

    assert_eq!(
        auth_file,
        serde_json::json!({
            "type": "kiro",
            "access_token": TOKEN_WITH_EMAIL_CLAIM,
            "refresh_token": REFRESH_TOKEN,
            "auth_method": "social",
            "provider": "Google",
            "last_refresh": "2026-08-15T12:00:00Z",
            "region": "us-east-1",
            "profile_arn": "arn:aws:codewhisperer:us-east-1:000000000000:profile/ABCDEF",
            "expires_at": "2026-08-15T13:00:00Z",
            "email": "dev@example.com",
        })
    );
    assert_eq!(
        kiro_auth_file_name(&token),
        "kiro-google-dev_example.com.json"
    );

    fs::remove_dir_all(&home).ok();
}

#[test]
fn enterprise_kiro_token_absorbs_its_device_registration() {
    let home = agent_test_home("kiro-idc-auth-file");
    let path = write_cache_file(
        &home,
        KIRO_SESSION_TOKEN_FILE,
        &serde_json::json!({
            "accessToken": TOKEN_WITHOUT_EMAIL_CLAIM,
            "refreshToken": "idc-refresh",
            "expiresAt": "2026-08-15T11:00:00Z",
            "authMethod": "IdC",
            "clientIdHash": "9f8c7b6a5d4e3f2a1b0c",
            "startUrl": "https://example.awsapps.com/start",
        })
        .to_string(),
    );
    write_cache_file(
        &home,
        "9f8c7b6a5d4e3f2a1b0c.json",
        r#"{"clientId":"registered-client","clientSecret":"registered-secret"}"#,
    );

    let token = read_kiro_token_file(&home, &path).unwrap();
    let auth_file = build_kiro_auth_file(&token, fixed_now());

    // No profileArn in the source token, so the field is omitted rather than blanked.
    assert_eq!(
        auth_file,
        serde_json::json!({
            "type": "kiro",
            "access_token": TOKEN_WITHOUT_EMAIL_CLAIM,
            "refresh_token": "idc-refresh",
            "auth_method": "idc",
            "provider": "IdC",
            "last_refresh": "2026-08-15T12:00:00Z",
            "region": "us-east-1",
            "expires_at": "2026-08-15T11:00:00Z",
            "client_id": "registered-client",
            "client_secret": "registered-secret",
            "client_id_hash": "9f8c7b6a5d4e3f2a1b0c",
            "start_url": "https://example.awsapps.com/start",
        })
    );

    // No account label is available, so the name stays stable through a digest instead.
    let name = kiro_auth_file_name(&token);
    assert!(
        name.starts_with("kiro-idc-account-") && name.ends_with(".json"),
        "unexpected auth file name: {name}"
    );
    assert_eq!(name, kiro_auth_file_name(&token));

    fs::remove_dir_all(&home).ok();
}

#[test]
fn device_registration_only_fills_missing_client_credentials() {
    let home = agent_test_home("kiro-device-registration");
    write_cache_file(
        &home,
        "9f8c7b6a5d4e3f2a1b0c.json",
        r#"{"clientId":"registered-client","clientSecret":"registered-secret"}"#,
    );
    let idc_token = |extra: serde_json::Value| {
        let mut token = serde_json::json!({
            "accessToken": TOKEN_WITHOUT_EMAIL_CLAIM,
            "refreshToken": "idc-refresh",
            "authMethod": "idc",
            "clientIdHash": "9f8c7b6a5d4e3f2a1b0c",
        });
        for (key, value) in extra.as_object().unwrap() {
            token[key] = value.clone();
        }
        token.to_string()
    };

    // A client id without a secret still needs the registration: renewal requires both.
    let partial = write_cache_file(
        &home,
        KIRO_SESSION_TOKEN_FILE,
        &idc_token(serde_json::json!({ "clientId": "token-client" })),
    );
    let token = read_kiro_token_file(&home, &partial).unwrap();
    assert_eq!(token.client_id, "token-client");
    assert_eq!(token.client_secret, "registered-secret");

    // A hash that tries to escape the cache directory is ignored.
    let traversing = write_cache_file(
        &home,
        "kiro-traversal.json",
        &idc_token(serde_json::json!({ "clientIdHash": "../../9f8c7b6a5d4e3f2a1b0c" })),
    );
    let token = read_kiro_token_file(&home, &traversing).unwrap();
    assert_eq!(token.client_id, "");
    assert_eq!(token.client_secret, "");

    fs::remove_dir_all(&home).ok();
}

#[test]
fn kiro_auth_method_falls_back_to_identity_center_markers() {
    let home = agent_test_home("kiro-auth-method");
    let token_without_method = |extra: serde_json::Value| {
        let mut token = serde_json::json!({
            "accessToken": TOKEN_WITH_EMAIL_CLAIM,
            "refreshToken": REFRESH_TOKEN,
        });
        for (key, value) in extra.as_object().unwrap() {
            token[key] = value.clone();
        }
        let path = write_cache_file(&home, KIRO_SESSION_TOKEN_FILE, &token.to_string());
        kiro_auth_method(&read_kiro_token_file(&home, &path).unwrap())
    };

    // Mirrors the inference the core's own Kiro importer performs.
    assert_eq!(
        token_without_method(
            serde_json::json!({ "startUrl": "https://example.awsapps.com/start" })
        ),
        KiroAuthMethod::IdentityCenter
    );
    assert_eq!(
        token_without_method(serde_json::json!({ "clientIdHash": "9f8c" })),
        KiroAuthMethod::IdentityCenter
    );
    assert_eq!(
        token_without_method(serde_json::json!({})),
        KiroAuthMethod::Imported
    );
    assert_eq!(
        token_without_method(serde_json::json!({ "authMethod": "something-new" })),
        KiroAuthMethod::Imported
    );
    assert_eq!(
        token_without_method(serde_json::json!({ "authMethod": "builderId" })),
        KiroAuthMethod::BuilderId
    );
    assert_eq!(
        token_without_method(serde_json::json!({ "authMethod": "GitHub" })),
        KiroAuthMethod::GitHub
    );

    fs::remove_dir_all(&home).ok();
}

#[test]
fn kiro_summaries_report_expiry_state_without_guessing() {
    let home = agent_test_home("kiro-summary");
    let expired_path = write_cache_file(
        &home,
        KIRO_SESSION_TOKEN_FILE,
        &serde_json::json!({
            "accessToken": TOKEN_WITH_EMAIL_CLAIM,
            "refreshToken": REFRESH_TOKEN,
            "expiresAt": "2026-08-15T11:59:59Z",
            "authMethod": "builderId",
        })
        .to_string(),
    );

    let token = read_kiro_token_file(&home, &expired_path).unwrap();
    assert_eq!(
        summarize_kiro_credential(
            &expired_path,
            KiroCredentialSource::Session,
            &token,
            fixed_now()
        ),
        KiroCredentialSummary {
            path: path_to_string(&expired_path),
            file_name: "kiro-aws-dev_example.com.json".to_string(),
            source: KiroCredentialSource::Session,
            email: "dev@example.com".to_string(),
            auth_method: "builder-id".to_string(),
            provider: "AWS".to_string(),
            region: "us-east-1".to_string(),
            start_url: String::new(),
            expires_at: Some("2026-08-15T11:59:59Z".to_string()),
            expired: true,
            expiry_unknown: false,
        }
    );

    // An expiry this app cannot read must not be reported as valid.
    let unreadable_expiry = write_cache_file(
        &home,
        "kiro-odd-expiry.json",
        &serde_json::json!({
            "accessToken": TOKEN_WITH_EMAIL_CLAIM,
            "refreshToken": REFRESH_TOKEN,
            "expiresAt": "1786000000",
        })
        .to_string(),
    );
    let token = read_kiro_token_file(&home, &unreadable_expiry).unwrap();
    let summary = summarize_kiro_credential(
        &unreadable_expiry,
        KiroCredentialSource::Cache,
        &token,
        fixed_now(),
    );
    assert_eq!(summary.expires_at, None);
    assert!(!summary.expired);
    assert!(summary.expiry_unknown);

    // A token that records no expiry at all is simply unknown-free.
    let no_expiry = write_cache_file(
        &home,
        "kiro-no-expiry.json",
        &serde_json::json!({
            "accessToken": TOKEN_WITH_EMAIL_CLAIM,
            "refreshToken": REFRESH_TOKEN,
        })
        .to_string(),
    );
    let token = read_kiro_token_file(&home, &no_expiry).unwrap();
    let summary =
        summarize_kiro_credential(&no_expiry, KiroCredentialSource::Cache, &token, fixed_now());
    assert_eq!(summary.expires_at, None);
    assert!(!summary.expired);
    assert!(!summary.expiry_unknown);

    fs::remove_dir_all(&home).ok();
}

#[test]
fn unusable_kiro_tokens_are_reported_with_a_reason_instead_of_imported() {
    let home = agent_test_home("kiro-warnings");
    write_cache_file(
        &home,
        KIRO_SESSION_TOKEN_FILE,
        &social_token_json("dup@x.io"),
    );
    // Same account through a second file: importing it would only overwrite the first.
    let duplicate = write_cache_file(
        &home,
        "kiro-google-copy.json",
        &social_token_json("dup@x.io"),
    );
    let missing_tokens = write_cache_file(
        &home,
        "kiro-broken.json",
        r#"{"accessToken":"only-access-token"}"#,
    );
    let unparsable = write_cache_file(&home, "kiro-unparsable.json", "not json");
    let too_large = write_cache_file(
        &home,
        "kiro-huge.json",
        &format!(
            r#"{{"accessToken":"{}","refreshToken":"{}"}}"#,
            "a".repeat(300 * 1024),
            REFRESH_TOKEN
        ),
    );

    let detection = inspect_kiro_credentials(&home, KiroCoreSupport::Unsupported);

    assert_eq!(detection.core_support, KiroCoreSupport::Unsupported);
    assert_eq!(
        detection.cache_directory,
        path_to_string(&kiro_sso_cache_dir(&home))
    );
    assert_eq!(
        detection
            .credentials
            .iter()
            .map(|credential| credential.file_name.as_str())
            .collect::<Vec<_>>(),
        vec!["kiro-google-dup_x.io.json"]
    );

    let reason_for = |path: &Path| {
        detection
            .warnings
            .iter()
            .find(|warning| warning.path == path_to_string(path))
            .map(|warning| warning.reason)
    };
    assert_eq!(
        reason_for(&missing_tokens),
        Some(KiroCredentialProblem::MissingTokens)
    );
    assert_eq!(
        reason_for(&unparsable),
        Some(KiroCredentialProblem::Unparsable)
    );
    assert_eq!(
        reason_for(&too_large),
        Some(KiroCredentialProblem::TooLarge)
    );
    assert_eq!(
        reason_for(&duplicate),
        Some(KiroCredentialProblem::DuplicateAccount)
    );
    assert_eq!(detection.warnings.len(), 4);

    // Nothing the web view receives may carry token material.
    let payload = serde_json::to_string(&detection).unwrap();
    assert!(!payload.contains(REFRESH_TOKEN));
    assert!(!payload.contains(TOKEN_WITH_EMAIL_CLAIM));

    fs::remove_dir_all(&home).ok();
}

#[test]
fn kiro_import_paths_are_confined_to_the_sso_cache_directory() {
    let home = agent_test_home("kiro-path-guard");
    let session = write_cache_file(&home, KIRO_SESSION_TOKEN_FILE, &social_token_json("a@x.io"));
    let outside = home.join("kiro-elsewhere.json");
    fs::write(&outside, social_token_json("a@x.io")).unwrap();
    let wrong_name = write_cache_file(&home, "aws-sso-token.json", "{}");

    assert_eq!(
        resolve_kiro_credential_path(&home, &path_to_string(&session)).unwrap(),
        session
    );
    // A traversal that lands back inside the cache directory is still the same file.
    let traversed = kiro_sso_cache_dir(&home)
        .join("..")
        .join("cache")
        .join(KIRO_SESSION_TOKEN_FILE);
    assert_eq!(
        resolve_kiro_credential_path(&home, &path_to_string(&traversed)).unwrap(),
        session
    );
    assert!(resolve_kiro_credential_path(&home, &path_to_string(&outside)).is_err());
    assert!(resolve_kiro_credential_path(&home, &path_to_string(&wrong_name)).is_err());
    assert!(resolve_kiro_credential_path(&home, "  ").is_err());
    assert!(resolve_kiro_credential_path(&home, "/etc/hosts").is_err());

    fs::remove_dir_all(&home).ok();
}

#[cfg(unix)]
#[test]
fn symlinked_credentials_are_neither_listed_nor_importable() {
    let home = agent_test_home("kiro-symlink-guard");
    write_cache_file(&home, KIRO_SESSION_TOKEN_FILE, &social_token_json("a@x.io"));
    let outside = home.join("stored-elsewhere.json");
    fs::write(&outside, social_token_json("b@x.io")).unwrap();
    let link = kiro_sso_cache_dir(&home).join("kiro-linked.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    // The link resolves outside the cache directory, so it is not offered and not importable.
    assert_eq!(
        discovered_names(&home),
        vec![KIRO_SESSION_TOKEN_FILE.to_string()]
    );
    assert!(resolve_kiro_credential_path(&home, &path_to_string(&link)).is_err());

    fs::remove_dir_all(&home).ok();
}

#[test]
fn core_marker_scan_spans_chunk_boundaries() {
    let home = agent_test_home("kiro-core-marker");
    let marker = b"kiro-auth-token.json";
    let path = home.join("core-binary");

    // Straddle the 1 MiB read boundary: a chunk-local search would miss this.
    let mut contents = vec![b'.'; 1024 * 1024 - marker.len() / 2];
    contents.extend_from_slice(marker);
    contents.extend(vec![b'.'; 1024]);
    fs::write(&path, &contents).unwrap();
    assert!(binary_contains_marker(&path, marker).unwrap());

    fs::write(&path, vec![b'.'; 4096]).unwrap();
    assert!(!binary_contains_marker(&path, marker).unwrap());
    assert!(binary_contains_marker(&home.join("missing"), marker).is_err());

    fs::remove_dir_all(&home).ok();
}

#[test]
fn access_token_email_claim_is_optional() {
    assert_eq!(
        extract_email_from_jwt(TOKEN_WITH_EMAIL_CLAIM),
        "dev@example.com"
    );
    assert_eq!(extract_email_from_jwt(TOKEN_WITHOUT_EMAIL_CLAIM), "");
    assert_eq!(extract_email_from_jwt("not-a-jwt"), "");
    assert_eq!(extract_email_from_jwt(""), "");
}

//! Environment-variable configuration parsing and validation.
//!
//! Variables follow the pattern `KANIBR_<CONFIG_KEY>_<SETTING>` for services
//! and `KANIBR_<GLOBAL>` for global options.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;
use url::Url;

/// Required settings for every service group.
const REQUIRED_SETTINGS: &[&str] = &[
    "SERVICE_NAME",
    "ISSUER_URL",
    "CLIENT_ID",
    "EXTERNAL_URL",
    "SOCKET_PATH",
];

/// Optional settings (have defaults).
const OPTIONAL_SETTINGS: &[&str] = &[
    "CLIENT_SECRET",
    "CLIENT_SECRET_FILE",
    "SCOPES",
    "SESSION_TTL",
];

/// All recognised per-service setting suffixes.
fn all_settings() -> Vec<&'static str> {
    let mut v: Vec<&str> = REQUIRED_SETTINGS.to_vec();
    v.extend_from_slice(OPTIONAL_SETTINGS);
    v
}

/// Global variable names (the part after the `KANIBR_` prefix).
const GLOBAL_VARS: &[&str] = &["COOKIE_SECRET", "COOKIE_SECRET_FILE", "LOG"];

const DEFAULT_SCOPES: &str = "openid profile email groups_name";
const MIN_SECRET_BYTES: usize = 32;
const DEFAULT_SESSION_TTL: i64 = 12 * 60 * 60;

// ── Types ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct GlobalConfig {
    /// Raw decoded bytes of the cookie signing/encryption secret.
    pub cookie_secret: Vec<u8>,
    /// Optional `tracing` filter string (from `KANIBR_LOG`).
    pub log_filter: Option<String>,
}

/// Per-service configuration.
// Debug is implemented manually to redact client_secret.
#[derive(Clone)]
pub struct ServiceConfig {
    /// The config group key (e.g. `CONFIG_A` from `KANIBR_CONFIG_A_SERVICE_NAME`).
    #[allow(dead_code)]
    pub config_key: String,
    /// Human-readable unique service name.
    pub service_name: String,
    /// Client-specific Kanidm OIDC issuer URL.
    pub issuer_url: Url,
    /// Kanidm integration / client ID.
    pub client_id: String,
    /// Kanidm basic client secret (not logged).
    pub client_secret: String,
    /// Protected origin (e.g. `https://app.example.com`).
    pub external_url: Url,
    /// Absolute Unix socket path for this service.
    pub socket_path: PathBuf,
    /// OIDC scopes to request.
    pub scopes: Vec<String>,
    /// Derived callback URL (`external_url/_kanidm-auth/callback`).
    pub callback_url: Url,
    /// Session cookie lifetime in seconds.
    pub session_ttl: i64,
}

impl std::fmt::Debug for ServiceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceConfig")
            .field("config_key", &self.config_key)
            .field("service_name", &self.service_name)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"***REDACTED***")
            .field("external_url", &self.external_url)
            .field("socket_path", &self.socket_path)
            .field("scopes", &self.scopes)
            .field("callback_url", &self.callback_url)
            .field("session_ttl", &self.session_ttl)
            .finish()
    }
}

#[derive(Debug)]
pub struct Config {
    pub global: GlobalConfig,
    pub services: Vec<ServiceConfig>,
}

// ── Entry points ─────────────────────────────────────────────────────────────

/// Parse configuration from the process environment.
pub fn parse_config() -> Result<Config> {
    let vars: HashMap<String, String> = env::vars()
        .filter(|(k, _)| k.starts_with("KANIBR_"))
        .collect();
    parse_from_vars(&vars)
}

/// Parse configuration from an explicit map (testable).
pub fn parse_from_vars(vars: &HashMap<String, String>) -> Result<Config> {
    let global = parse_global(vars)?;
    let services = parse_services(vars)?;

    if services.is_empty() {
        bail!("no services configured; set at least one KANIBR_<KEY>_SERVICE_NAME");
    }

    validate_uniqueness(&services)?;
    Ok(Config { global, services })
}

// ── Internal parsing helpers ─────────────────────────────────────────────────

fn parse_global(vars: &HashMap<String, String>) -> Result<GlobalConfig> {
    let raw_secret = read_secret(vars, "KANIBR_COOKIE_SECRET", "KANIBR_COOKIE_SECRET_FILE")?;
    let cookie_secret = base64::engine::general_purpose::STANDARD
        .decode(&raw_secret)
        .context("cookie secret must be valid base64")?;
    if cookie_secret.len() < MIN_SECRET_BYTES {
        bail!(
            "KANIBR_COOKIE_SECRET must decode to at least {} bytes (got {})",
            MIN_SECRET_BYTES,
            cookie_secret.len()
        );
    }

    let log_filter = vars.get("KANIBR_LOG").cloned();

    Ok(GlobalConfig {
        cookie_secret,
        log_filter,
    })
}

fn parse_services(vars: &HashMap<String, String>) -> Result<Vec<ServiceConfig>> {
    // Discover config keys from variables ending in _SERVICE_NAME.
    let mut config_keys: Vec<String> = vars
        .keys()
        .filter_map(|k| {
            k.strip_prefix("KANIBR_")?
                .strip_suffix("_SERVICE_NAME")
                .map(str::to_owned)
        })
        .collect();
    config_keys.sort();

    // Validate each config key.
    for key in &config_keys {
        validate_config_key(key)?;
    }

    // Build the set of all "known" variable names for unknown-var checking.
    let mut known: HashSet<String> = HashSet::new();
    for gv in GLOBAL_VARS {
        known.insert(format!("KANIBR_{gv}"));
    }
    for key in &config_keys {
        for setting in all_settings() {
            known.insert(format!("KANIBR_{key}_{setting}"));
        }
    }

    // Reject any KANIBR_ var that is not in the known set.
    for k in vars.keys() {
        if !known.contains(k) {
            bail!("unknown KANIBR variable: {k}");
        }
    }

    let mut services = Vec::new();
    for key in &config_keys {
        let svc = parse_service(key, vars)
            .with_context(|| format!("parsing service config for key {key}"))?;
        services.push(svc);
    }
    Ok(services)
}

fn validate_config_key(key: &str) -> Result<()> {
    if key.is_empty() {
        bail!("config key must not be empty");
    }
    if !key
        .chars()
        .all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
    {
        bail!("config key {key:?} contains invalid characters; only A-Z, 0-9, _ are allowed");
    }
    Ok(())
}

fn parse_service(key: &str, vars: &HashMap<String, String>) -> Result<ServiceConfig> {
    let get = |setting: &str| -> Result<String> {
        let var = format!("KANIBR_{key}_{setting}");
        vars.get(&var)
            .cloned()
            .with_context(|| format!("{var} is required"))
    };

    let service_name = get("SERVICE_NAME")?;
    if service_name.is_empty() {
        bail!("SERVICE_NAME must not be empty");
    }

    let issuer_url = {
        let u = parse_url(&get("ISSUER_URL")?, "ISSUER_URL")?;
        if u.scheme() != "https" {
            bail!("ISSUER_URL must use https (got {:?})", u.scheme());
        }
        validate_url_authority(&u, "ISSUER_URL")?;
        if u.query().is_some() || u.fragment().is_some() {
            bail!("ISSUER_URL must not contain a query or fragment");
        }
        u
    };
    let client_id = get("CLIENT_ID")?;
    if client_id.is_empty() {
        bail!("CLIENT_ID must not be empty");
    }
    let client_secret = read_secret(
        vars,
        &format!("KANIBR_{key}_CLIENT_SECRET"),
        &format!("KANIBR_{key}_CLIENT_SECRET_FILE"),
    )?;
    if client_secret.is_empty() {
        bail!("CLIENT_SECRET must not be empty");
    }

    let external_url = {
        let raw = get("EXTERNAL_URL")?;
        let u = parse_url(&raw, "EXTERNAL_URL")?;
        if u.scheme() != "https" {
            bail!("EXTERNAL_URL must use https (got {:?})", u.scheme());
        }
        validate_url_authority(&u, "EXTERNAL_URL")?;
        // External URL must be an origin (no path beyond "/").
        if u.path() != "/" && !u.path().is_empty() {
            bail!("EXTERNAL_URL must be an origin without a path component");
        }
        if u.query().is_some() || u.fragment().is_some() {
            bail!("EXTERNAL_URL must not contain a query or fragment");
        }
        u
    };

    let socket_path = {
        let raw = get("SOCKET_PATH")?;
        let p = PathBuf::from(&raw);
        if !p.is_absolute() {
            bail!("SOCKET_PATH must be an absolute path, got {raw:?}");
        }
        p
    };

    let scopes: Vec<String> = vars
        .get(&format!("KANIBR_{key}_SCOPES"))
        .map(|s| s.as_str())
        .unwrap_or(DEFAULT_SCOPES)
        .split_whitespace()
        .map(str::to_owned)
        .collect();

    if !scopes.contains(&"openid".to_owned()) {
        bail!("SCOPES must include 'openid'");
    }

    let callback_url = external_url
        .join("/_kanidm-auth/callback")
        .context("constructing callback URL")?;

    let session_ttl = match vars.get(&format!("KANIBR_{key}_SESSION_TTL")) {
        Some(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|ttl| *ttl > 0)
            .map(i64::from)
            .with_context(|| {
                format!("SESSION_TTL must be a positive number of seconds, got {raw:?}")
            })?,
        None => DEFAULT_SESSION_TTL,
    };

    Ok(ServiceConfig {
        config_key: key.to_owned(),
        service_name,
        issuer_url,
        client_id,
        client_secret,
        external_url,
        socket_path,
        scopes,
        callback_url,
        session_ttl,
    })
}

fn parse_url(raw: &str, label: &str) -> Result<Url> {
    Url::parse(raw).with_context(|| format!("{label} is not a valid URL: {raw:?}"))
}

fn read_secret(
    vars: &HashMap<String, String>,
    value_variable: &str,
    file_variable: &str,
) -> Result<String> {
    match (vars.get(value_variable), vars.get(file_variable)) {
        (Some(_), Some(_)) => {
            bail!("{value_variable} and {file_variable} are mutually exclusive")
        }
        (Some(value), None) => Ok(value.clone()),
        (None, Some(path)) => {
            let value = fs::read_to_string(path)
                .with_context(|| format!("failed to read secret from {file_variable}"))?;
            Ok(value.trim_end_matches(['\r', '\n']).to_owned())
        }
        (None, None) => {
            bail!("one of {value_variable} or {file_variable} is required")
        }
    }
}

fn validate_url_authority(url: &Url, label: &str) -> Result<()> {
    if url.host_str().is_none() {
        bail!("{label} must include a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} must not contain credentials");
    }
    Ok(())
}

fn validate_uniqueness(services: &[ServiceConfig]) -> Result<()> {
    let mut names: HashSet<&str> = HashSet::new();
    let mut sockets: HashSet<&std::path::Path> = HashSet::new();
    let mut origins: HashSet<String> = HashSet::new();

    for svc in services {
        if !names.insert(&svc.service_name) {
            bail!("duplicate service_name {:?}", svc.service_name);
        }
        if !sockets.insert(&svc.socket_path) {
            bail!("duplicate socket_path {:?}", svc.socket_path);
        }
        let origin = svc.external_url.origin().ascii_serialization();
        if !origins.insert(origin.clone()) {
            bail!("duplicate external URL origin {origin:?}");
        }
    }
    Ok(())
}

// ── Test helpers ──────────────────────────────────────────────────────────────

/// Build a minimal [`ServiceConfig`] for use in unit tests that do not bind a
/// real socket or perform OIDC discovery.
#[cfg(test)]
pub fn test_service_config() -> ServiceConfig {
    ServiceConfig {
        config_key: "TEST".to_string(),
        service_name: "test-service".to_string(),
        issuer_url: "https://test.example.com/oauth2/openid/test/"
            .parse()
            .unwrap(),
        client_id: "test-client".to_string(),
        client_secret: "test-secret".to_string(),
        external_url: "https://app.example.com".parse().unwrap(),
        socket_path: PathBuf::from("/no/such/path/test.sock"),
        scopes: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        callback_url: "https://app.example.com/_kanidm-auth/callback"
            .parse()
            .unwrap(),
        session_ttl: DEFAULT_SESSION_TTL,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static SECRET_FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn secret_file(contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "kanibr-config-test-{}-{}",
            std::process::id(),
            SECRET_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).expect("write test secret file");
        path
    }

    /// Build a minimal valid variable map for a single service.
    fn base_vars() -> HashMap<String, String> {
        let mut m = HashMap::new();
        // Global
        m.insert(
            "KANIBR_COOKIE_SECRET".into(),
            // 32 random bytes, base64-encoded
            base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        );
        // Service MY
        m.insert("KANIBR_MY_SERVICE_NAME".into(), "my-service".into());
        m.insert(
            "KANIBR_MY_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/myapp/".into(),
        );
        m.insert("KANIBR_MY_CLIENT_ID".into(), "myapp".into());
        m.insert("KANIBR_MY_CLIENT_SECRET".into(), "s3cr3t".into());
        m.insert(
            "KANIBR_MY_EXTERNAL_URL".into(),
            "https://app.example.com/".into(),
        );
        m.insert("KANIBR_MY_SOCKET_PATH".into(), "/run/kanibr/my.sock".into());
        m
    }

    #[test]
    fn test_valid_single_service() {
        let vars = base_vars();
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.services.len(), 1);
        let svc = &cfg.services[0];
        assert_eq!(svc.service_name, "my-service");
        assert_eq!(svc.config_key, "MY");
        assert_eq!(svc.client_id, "myapp");
        assert_eq!(svc.socket_path, PathBuf::from("/run/kanibr/my.sock"));
        assert!(svc.scopes.contains(&"openid".to_owned()));
    }

    #[test]
    fn test_default_scopes() {
        let vars = base_vars();
        let cfg = parse_from_vars(&vars).expect("should parse");
        let scopes = &cfg.services[0].scopes;
        assert!(scopes.contains(&"openid".to_owned()));
        assert!(scopes.contains(&"profile".to_owned()));
        assert!(scopes.contains(&"email".to_owned()));
        assert!(scopes.contains(&"groups_name".to_owned()));
    }

    #[test]
    fn test_custom_scopes() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_SCOPES".into(), "openid email".into());
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.services[0].scopes, vec!["openid", "email"]);
    }

    #[test]
    fn test_scopes_must_include_openid() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_SCOPES".into(), "email profile".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_default_session_ttl() {
        let cfg = parse_from_vars(&base_vars()).expect("should parse");
        assert_eq!(cfg.services[0].session_ttl, 43_200);
    }

    #[test]
    fn test_custom_session_ttl() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_SESSION_TTL".into(), "3600".into());
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.services[0].session_ttl, 3600);
    }

    #[test]
    fn test_invalid_session_ttl_rejected() {
        for bad in ["0", "-5", "abc", "", "9223372036854775807"] {
            let mut vars = base_vars();
            vars.insert("KANIBR_MY_SESSION_TTL".into(), bad.into());
            assert!(parse_from_vars(&vars).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn test_valid_two_services() {
        let mut vars = base_vars();
        vars.insert("KANIBR_OTHER_SERVICE_NAME".into(), "other-service".into());
        vars.insert(
            "KANIBR_OTHER_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/otherapp/".into(),
        );
        vars.insert("KANIBR_OTHER_CLIENT_ID".into(), "otherapp".into());
        vars.insert("KANIBR_OTHER_CLIENT_SECRET".into(), "other-s3cr3t".into());
        vars.insert(
            "KANIBR_OTHER_EXTERNAL_URL".into(),
            "https://other.example.com/".into(),
        );
        vars.insert(
            "KANIBR_OTHER_SOCKET_PATH".into(),
            "/run/kanibr/other.sock".into(),
        );
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.services.len(), 2);
    }

    #[test]
    fn test_missing_required_field() {
        let mut vars = base_vars();
        vars.remove("KANIBR_MY_CLIENT_SECRET");
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_client_secret_loaded_from_file() {
        let mut vars = base_vars();
        let path = secret_file("client-secret-from-file\r\n");
        vars.remove("KANIBR_MY_CLIENT_SECRET");
        vars.insert(
            "KANIBR_MY_CLIENT_SECRET_FILE".into(),
            path.display().to_string(),
        );

        let config = parse_from_vars(&vars).expect("client secret file should parse");
        assert_eq!(config.services[0].client_secret, "client-secret-from-file");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn test_client_secret_value_and_file_are_mutually_exclusive() {
        let mut vars = base_vars();
        let path = secret_file("unused");
        vars.insert(
            "KANIBR_MY_CLIENT_SECRET_FILE".into(),
            path.display().to_string(),
        );

        let error = format!("{:#}", parse_from_vars(&vars).unwrap_err());
        assert!(error.contains("mutually exclusive"));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn test_client_secret_requires_value_or_file() {
        let mut vars = base_vars();
        vars.remove("KANIBR_MY_CLIENT_SECRET");

        let error = format!("{:#}", parse_from_vars(&vars).unwrap_err());
        assert!(error.contains("CLIENT_SECRET"));
    }

    #[test]
    fn test_duplicate_service_name() {
        let mut vars = base_vars();
        vars.insert("KANIBR_B_SERVICE_NAME".into(), "my-service".into()); // same name
        vars.insert(
            "KANIBR_B_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/b/".into(),
        );
        vars.insert("KANIBR_B_CLIENT_ID".into(), "b".into());
        vars.insert("KANIBR_B_CLIENT_SECRET".into(), "b-sec".into());
        vars.insert(
            "KANIBR_B_EXTERNAL_URL".into(),
            "https://b.example.com/".into(),
        );
        vars.insert("KANIBR_B_SOCKET_PATH".into(), "/run/kanibr/b.sock".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_duplicate_socket_path() {
        let mut vars = base_vars();
        vars.insert("KANIBR_B_SERVICE_NAME".into(), "b-service".into());
        vars.insert(
            "KANIBR_B_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/b/".into(),
        );
        vars.insert("KANIBR_B_CLIENT_ID".into(), "b".into());
        vars.insert("KANIBR_B_CLIENT_SECRET".into(), "b-sec".into());
        vars.insert(
            "KANIBR_B_EXTERNAL_URL".into(),
            "https://b.example.com/".into(),
        );
        vars.insert("KANIBR_B_SOCKET_PATH".into(), "/run/kanibr/my.sock".into()); // same path
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_duplicate_external_origin() {
        let mut vars = base_vars();
        vars.insert("KANIBR_B_SERVICE_NAME".into(), "b-service".into());
        vars.insert(
            "KANIBR_B_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/b/".into(),
        );
        vars.insert("KANIBR_B_CLIENT_ID".into(), "b".into());
        vars.insert("KANIBR_B_CLIENT_SECRET".into(), "b-sec".into());
        vars.insert(
            "KANIBR_B_EXTERNAL_URL".into(),
            "https://app.example.com/".into(),
        ); // same origin
        vars.insert("KANIBR_B_SOCKET_PATH".into(), "/run/kanibr/b.sock".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_unknown_setting_rejected() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_UNKNOWN_FIELD".into(), "value".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_weak_secret_rejected() {
        let mut vars = base_vars();
        // Only 16 bytes
        vars.insert(
            "KANIBR_COOKIE_SECRET".into(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 16]),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_invalid_base64_secret_rejected() {
        let mut vars = base_vars();
        vars.insert("KANIBR_COOKIE_SECRET".into(), "!!!not-base64!!!".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_cookie_secret_loaded_from_file() {
        let mut vars = base_vars();
        let path = secret_file(&format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode([7u8; 32])
        ));
        vars.remove("KANIBR_COOKIE_SECRET");
        vars.insert(
            "KANIBR_COOKIE_SECRET_FILE".into(),
            path.display().to_string(),
        );

        let config = parse_from_vars(&vars).expect("cookie secret file should parse");
        assert_eq!(config.global.cookie_secret, vec![7u8; 32]);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn test_cookie_secret_value_and_file_are_mutually_exclusive() {
        let mut vars = base_vars();
        let path = secret_file("unused");
        vars.insert(
            "KANIBR_COOKIE_SECRET_FILE".into(),
            path.display().to_string(),
        );

        let error = parse_from_vars(&vars).unwrap_err().to_string();
        assert!(error.contains("mutually exclusive"));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn test_cookie_secret_file_read_error_identifies_variable() {
        let mut vars = base_vars();
        vars.remove("KANIBR_COOKIE_SECRET");
        vars.insert(
            "KANIBR_COOKIE_SECRET_FILE".into(),
            "/definitely/missing/kanibr-cookie-secret".into(),
        );

        let error = parse_from_vars(&vars).unwrap_err().to_string();
        assert!(error.contains("KANIBR_COOKIE_SECRET_FILE"));
    }

    #[test]
    fn test_invalid_config_key_rejected() {
        let mut vars = HashMap::new();
        vars.insert(
            "KANIBR_COOKIE_SECRET".into(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        );
        // lowercase in key
        vars.insert("KANIBR_lower_SERVICE_NAME".into(), "svc".into());
        vars.insert(
            "KANIBR_lower_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/svc/".into(),
        );
        vars.insert("KANIBR_lower_CLIENT_ID".into(), "svc".into());
        vars.insert("KANIBR_lower_CLIENT_SECRET".into(), "sec".into());
        vars.insert(
            "KANIBR_lower_EXTERNAL_URL".into(),
            "https://svc.example.com/".into(),
        );
        vars.insert(
            "KANIBR_lower_SOCKET_PATH".into(),
            "/run/kanibr/svc.sock".into(),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_non_absolute_socket_path_rejected() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_SOCKET_PATH".into(), "relative/path.sock".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_invalid_issuer_url_rejected() {
        let mut vars = base_vars();
        vars.insert("KANIBR_MY_ISSUER_URL".into(), "not-a-url".into());
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_issuer_url_with_fragment_rejected() {
        let mut vars = base_vars();
        vars.insert(
            "KANIBR_MY_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/myapp/#fragment".into(),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_external_url_with_query_rejected() {
        let mut vars = base_vars();
        vars.insert(
            "KANIBR_MY_EXTERNAL_URL".into(),
            "https://app.example.com/?unexpected=true".into(),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_external_url_with_credentials_rejected() {
        let mut vars = base_vars();
        vars.insert(
            "KANIBR_MY_EXTERNAL_URL".into(),
            "https://user:password@app.example.com/".into(),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_no_services_rejected() {
        let mut vars = HashMap::new();
        vars.insert(
            "KANIBR_COOKIE_SECRET".into(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        );
        assert!(parse_from_vars(&vars).is_err());
    }

    #[test]
    fn test_callback_url_derived() {
        let vars = base_vars();
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(
            cfg.services[0].callback_url.as_str(),
            "https://app.example.com/_kanidm-auth/callback"
        );
    }

    #[test]
    fn test_log_filter_parsed() {
        let mut vars = base_vars();
        vars.insert("KANIBR_LOG".into(), "debug,hyper=warn".into());
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.global.log_filter.as_deref(), Some("debug,hyper=warn"));
    }

    #[test]
    fn test_compound_config_key() {
        let mut vars = HashMap::new();
        vars.insert(
            "KANIBR_COOKIE_SECRET".into(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        );
        vars.insert("KANIBR_CONFIG_A_SERVICE_NAME".into(), "svc-a".into());
        vars.insert(
            "KANIBR_CONFIG_A_ISSUER_URL".into(),
            "https://idm.example.com/oauth2/openid/a/".into(),
        );
        vars.insert("KANIBR_CONFIG_A_CLIENT_ID".into(), "a".into());
        vars.insert("KANIBR_CONFIG_A_CLIENT_SECRET".into(), "sec-a".into());
        vars.insert(
            "KANIBR_CONFIG_A_EXTERNAL_URL".into(),
            "https://a.example.com/".into(),
        );
        vars.insert(
            "KANIBR_CONFIG_A_SOCKET_PATH".into(),
            "/run/kanibr/a.sock".into(),
        );
        let cfg = parse_from_vars(&vars).expect("should parse");
        assert_eq!(cfg.services[0].config_key, "CONFIG_A");
    }
}

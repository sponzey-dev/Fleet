//! Immutable Agent-only OpenBao bootstrap descriptors.
//! Actual reference parsing, credential/CA reads and provider I/O belong to Agent composition.

use std::fmt::{Debug, Display, Formatter};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

pub const OPENBAO_MAX_CONFIG_BYTES: usize = 128 * 1024;
pub const OPENBAO_MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
pub const OPENBAO_MAX_CA_BYTES: usize = 16 * 1024;
pub const OPENBAO_MAX_BINDINGS: usize = 256;
pub const OPENBAO_MAX_PATH_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenBaoBootstrapError {
    InvalidOrigin,
    InvalidPath,
    InvalidMapping,
    InvalidCredential,
    InvalidCa,
    InvalidConfiguration,
    UnsafeFile,
    ResourceLimit,
    Io,
    UnsupportedPlatform,
}

impl Display for OpenBaoBootstrapError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidOrigin => "OpenBao requires a fixed HTTPS origin",
            Self::InvalidPath => "OpenBao bootstrap path is invalid",
            Self::InvalidMapping => "OpenBao reference mapping is invalid",
            Self::InvalidCredential => "OpenBao bootstrap credential is invalid",
            Self::InvalidCa => "OpenBao public CA is invalid",
            Self::InvalidConfiguration => "OpenBao bootstrap configuration is invalid",
            Self::UnsafeFile => "OpenBao bootstrap file is unsafe",
            Self::ResourceLimit => "OpenBao bootstrap resource limit exceeded",
            Self::Io => "OpenBao bootstrap input unavailable",
            Self::UnsupportedPlatform => {
                "OpenBao bootstrap requires a supported Unix file boundary"
            }
        })
    }
}

impl std::error::Error for OpenBaoBootstrapError {}

#[derive(Clone, PartialEq, Eq)]
pub struct AgentOpenBaoSettings {
    origin: String,
    auth_mount: String,
    credential_path: PathBuf,
    ca_cert_path: PathBuf,
}

impl Debug for AgentOpenBaoSettings {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgentOpenBaoSettings([REDACTED])")
    }
}

impl AgentOpenBaoSettings {
    pub fn new(
        origin: &str,
        auth_mount: &str,
        credential_path: PathBuf,
        ca_cert_path: PathBuf,
    ) -> Result<Self, OpenBaoBootstrapError> {
        let origin = fixed_https_origin(origin).ok_or(OpenBaoBootstrapError::InvalidOrigin)?;
        if !valid_openbao_path(auth_mount, 128) {
            return Err(OpenBaoBootstrapError::InvalidMapping);
        }
        if !valid_bootstrap_path(&credential_path) || !valid_bootstrap_path(&ca_cert_path) {
            return Err(OpenBaoBootstrapError::InvalidPath);
        }
        Ok(Self {
            origin,
            auth_mount: auth_mount.to_owned(),
            credential_path,
            ca_cert_path,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn auth_mount(&self) -> &str {
        &self.auth_mount
    }
    pub fn credential_path(&self) -> &Path {
        &self.credential_path
    }
    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }
}

fn valid_bootstrap_path(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        && path
            .to_str()
            .is_some_and(|value| value.split('/').all(|part| !matches!(part, "." | "..")))
}

fn fixed_https_origin(value: &str) -> Option<String> {
    if value.len() > 2048 || !value.is_ascii() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let authority = value.strip_prefix("https://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '\\', '@', '?', '#', '%']) {
        return None;
    }
    let port = if let Some(ipv6) = authority.strip_prefix('[') {
        let (host, remainder) = ipv6.split_once(']')?;
        let address = host.parse::<Ipv6Addr>().ok()?;
        if address.is_unspecified()
            || address
                .to_ipv4_mapped()
                .is_some_and(|v4| v4.is_unspecified())
        {
            return None;
        }
        if remainder.is_empty() {
            None
        } else {
            Some(remainder.strip_prefix(':')?)
        }
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        if host.is_empty()
            || host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        let last = host.rsplit('.').next()?;
        // Reject noncanonical WHATWG IPv4 forms (0, 127.1, octal, hexadecimal).
        let numeric_host = last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|part| part.bytes().all(|b| b.is_ascii_hexdigit()));
        if numeric_host && host.parse::<Ipv4Addr>().ok()?.is_unspecified() {
            return None;
        }
        port
    };
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok()? == 0)
    {
        return None;
    }
    Some(format!("https://{authority}"))
}

/// Provider URL segments use a deliberately bounded, unambiguous ASCII path subset.
/// This is independent of the existing domain SecretRef grammar.
pub fn valid_openbao_path(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(origin: &str) -> Result<AgentOpenBaoSettings, OpenBaoBootstrapError> {
        AgentOpenBaoSettings::new(
            origin,
            "approle",
            "/private/credential.json".into(),
            "/private/ca.pem".into(),
        )
    }

    #[test]
    fn openbao_settings_accept_only_fixed_https_origins_and_redact_debug() {
        for origin in [
            "https://localhost:38200",
            "https://bao.example.com",
            "https://127.0.0.1:8200/",
            "https://[::1]:8200",
            "https://bao.example:443/",
        ] {
            let settings = settings(origin).unwrap();
            assert_eq!(settings.origin(), origin.trim_end_matches('/'));
            assert_eq!(settings.auth_mount(), "approle");
            assert_eq!(
                settings.credential_path(),
                Path::new("/private/credential.json")
            );
            let debug = format!("{settings:?}");
            assert!(!debug.contains("credential.json"));
            assert!(!debug.contains("bao.example.com"));
        }
    }

    #[test]
    fn openbao_settings_reject_url_ambiguity_without_echoing_inputs() {
        for origin in [
            "",
            "http://localhost",
            "https://",
            "https://0.0.0.0:8200",
            "https://[::]:8200",
            "https://[::ffff:0.0.0.0]:8200",
            "https://user:raw-secret@bao.example",
            "https://bao.example/a",
            "https://bao.example?token=raw-secret",
            "https://bao.example#raw-secret",
            "https://bao.example\\evil",
            "https://bao.example%2f",
            "https://bao.example:0",
            "https://bao.example:65536",
            "https://bao.example:evil",
            "https://bao..example",
            "https://-bao.example",
            "https://0",
            "https://0x0",
            "https://127.1",
            "https://0177.0.0.1",
            "https://bao.example\n",
        ] {
            let error = settings(origin).unwrap_err();
            assert_eq!(error, OpenBaoBootstrapError::InvalidOrigin);
            assert!(!format!("{error:?} {error}").contains("raw-secret"));
        }
    }

    #[test]
    fn openbao_settings_reject_relative_traversal_and_invalid_auth_mount() {
        for path in [
            "relative.json",
            "/",
            "/private/../credential.json",
            "/private/./credential.json",
        ] {
            assert_eq!(
                AgentOpenBaoSettings::new(
                    "https://localhost",
                    "approle",
                    path.into(),
                    "/private/ca.pem".into()
                )
                .unwrap_err(),
                OpenBaoBootstrapError::InvalidPath
            );
        }
        for mount in [
            "",
            "../approle",
            "approle?token=x",
            "/approle",
            "approle//nested",
        ] {
            assert_eq!(
                AgentOpenBaoSettings::new(
                    "https://localhost",
                    mount,
                    "/private/c.json".into(),
                    "/private/ca.pem".into()
                )
                .unwrap_err(),
                OpenBaoBootstrapError::InvalidMapping
            );
        }
    }

    #[test]
    fn openbao_paths_reject_url_and_traversal_segments() {
        assert!(valid_openbao_path("team/app.key-1", 512));
        for value in [
            "", "/", ".", "..", "a/../b", "a//b", "a?b", "a#b", "a%b", "a\\b",
        ] {
            assert!(!valid_openbao_path(value, 512));
        }
        assert!(!valid_openbao_path(&"x".repeat(513), 512));
    }
}

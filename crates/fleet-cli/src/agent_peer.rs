//! Separates strict Controller identity decoding from fail-closed implementation
//! compatibility. Profile data is not an authentication or execution grant.

use serde::Deserialize;

/// Authenticated identity inputs and a separate, fail-closed implementation hint.
#[derive(Debug, Deserialize)]
pub(super) struct ControllerPeerIdentity {
    pub(super) controller_public_key: String,
    pub(super) controller_fingerprint: String,
    #[serde(default)]
    pub(super) controller_signing_public_key: String,
    #[serde(default)]
    pub(super) controller_signing_fingerprint: String,
    #[serde(default, rename = "tls_endpoint")]
    _tls_endpoint: TlsEndpoint,
    #[serde(skip)]
    storage_guard_supported: bool,
}

// Preserve the existing identity decoder's TLS shape validation even though the
// Agent's signing trust is independent of the HTTP endpoint's TLS metadata.
#[derive(Debug, Default, Deserialize)]
struct TlsEndpoint {
    #[serde(rename = "external_url")]
    _external_url: Option<String>,
    #[serde(rename = "tls_enabled")]
    _tls_enabled: bool,
}

impl ControllerPeerIdentity {
    pub(super) fn storage_guard_supported(&self) -> bool {
        self.storage_guard_supported
    }
}

/// Invalid compatibility metadata denies new execution without denying report
/// reconnection. Invalid identity fields still reject the entire response.
pub(super) fn parse_identity(body: &str) -> Result<ControllerPeerIdentity, serde_json::Error> {
    #[derive(Deserialize)]
    struct Profile {
        storage_guard_profile: Option<String>,
    }

    let mut identity: ControllerPeerIdentity = serde_json::from_str(body)?;
    identity.storage_guard_supported = serde_json::from_str::<Profile>(body)
        .ok()
        .and_then(|profile| profile.storage_guard_profile)
        .is_some_and(|profile| profile == fleet_protocol::FLEET_STORAGE_PROFILE);
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(profile: &str) -> String {
        format!(
            r#"{{"controller_public_key":"public-key","controller_fingerprint":"fingerprint"{profile}}}"#
        )
    }

    #[test]
    fn supported_profile_is_explicit_and_missing_invalid_or_duplicate_profile_does_not_block_identity()
     {
        let supported =
            parse_identity(&response(r#", "storage_guard_profile":"fleet_storage_v1""#)).unwrap();
        assert!(supported.storage_guard_supported());
        for property in [
            "",
            r#", "storage_guard_profile":null"#,
            r#", "storage_guard_profile":false"#,
            r#", "storage_guard_profile":1"#,
            r#", "storage_guard_profile":{}"#,
            r#", "storage_guard_profile":[]"#,
            r#", "storage_guard_profile":"future""#,
            r#", "storage_guard_profile":"fleet_storage_v1", "storage_guard_profile":"fleet_storage_v1""#,
            r#", "storage_guard_profile":null, "storage_guard_profile":"fleet_storage_v1""#,
        ] {
            let identity = parse_identity(&response(property)).unwrap();
            assert!(!identity.storage_guard_supported(), "{property}");
            assert_eq!(identity.controller_public_key, "public-key");
            assert_eq!(identity.controller_fingerprint, "fingerprint");
        }
    }

    #[test]
    fn profile_cannot_hide_an_invalid_identity_or_change_existing_tls_shape_validation() {
        for body in [
            r#"{}"#,
            r#"{"controller_public_key":"key"}"#,
            r#"{"controller_public_key":false,"controller_fingerprint":"fp","storage_guard_profile":"fleet_storage_v1"}"#,
            r#"{"controller_public_key":"key","controller_public_key":"other","controller_fingerprint":"fp"}"#,
            r#"{"controller_public_key":"key","controller_fingerprint":"fp","tls_endpoint":null}"#,
            r#"{"controller_public_key":"key","controller_fingerprint":"fp","tls_endpoint":{}}"#,
        ] {
            assert!(parse_identity(body).is_err(), "{body}");
        }
    }

    #[test]
    fn unknown_profile_payload_is_not_retained_in_diagnostics_or_authentication_fields() {
        let identity = parse_identity(&response(r#", "storage_guard_profile":{"private":"private-profile-marker"}, "tls_endpoint":{"external_url":"https://localhost","tls_enabled":true}"#)).unwrap();
        assert!(!identity.storage_guard_supported());
        assert!(!format!("{identity:?}").contains("private-profile-marker"));
    }
}

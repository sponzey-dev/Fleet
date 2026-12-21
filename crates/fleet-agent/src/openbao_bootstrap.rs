//! Bootstrap-only Agent provider factory with private immutable credentials.
//! This boundary performs bounded file reads and constructs an HTTPS-only client;
//! it never logs in, reads KV data, discovers environment proxies or reloads configuration.

use fleet_core::openbao::{
    AgentOpenBaoSettings, OPENBAO_MAX_BINDINGS, OPENBAO_MAX_CA_BYTES, OPENBAO_MAX_CONFIG_BYTES,
    OPENBAO_MAX_CREDENTIAL_BYTES, OPENBAO_MAX_PATH_BYTES, OpenBaoBootstrapError as Error,
    valid_openbao_path,
};
use fleet_domain::SecretRef;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigInput {
    kind: String,
    origin: String,
    auth_mount: String,
    credential_file: std::path::PathBuf,
    ca_cert_file: std::path::PathBuf,
    bindings: Vec<BindingInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingInput {
    reference: String,
    mount: String,
    path: String,
    field: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppRoleCredentials {
    pub(crate) role_id: Zeroizing<String>,
    pub(crate) secret_id: Zeroizing<String>,
}

impl Debug for AppRoleCredentials {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AppRoleCredentials([REDACTED])")
    }
}

/// Exact local KV location; no Job input may replace these values.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenBaoSecretLocation {
    mount: String,
    path: String,
    field: String,
}

impl Debug for OpenBaoSecretLocation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OpenBaoSecretLocation([REDACTED])")
    }
}

impl OpenBaoSecretLocation {
    pub fn mount(&self) -> &str {
        &self.mount
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn field(&self) -> &str {
        &self.field
    }
}

/// One process bootstrap. Credentials are wiped on final owner drop, never serialized.
/// The HTTP client has no credential default headers and is shared without mutable auth state.
pub struct OpenBaoBootstrap {
    settings: AgentOpenBaoSettings,
    bindings: BTreeMap<SecretRef, OpenBaoSecretLocation>,
    pub(crate) credentials: AppRoleCredentials,
    ca_pem: Vec<u8>,
    client: Client,
}

impl Debug for OpenBaoBootstrap {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenBaoBootstrap")
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl OpenBaoBootstrap {
    /// Reads all inputs once. Later file changes affect only an explicit new bootstrap.
    #[cfg(unix)]
    pub fn load(config_file: &Path) -> Result<Self, Error> {
        let bytes = read_bootstrap_file(config_file, OPENBAO_MAX_CONFIG_BYTES, true)?;
        let input: ConfigInput =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidConfiguration)?;
        if input.kind != "openbao_kv_v2" {
            return Err(Error::InvalidConfiguration);
        }
        let settings = AgentOpenBaoSettings::new(
            &input.origin,
            &input.auth_mount,
            input.credential_file,
            input.ca_cert_file,
        )?;
        if input.bindings.len() > OPENBAO_MAX_BINDINGS {
            return Err(Error::ResourceLimit);
        }
        if input.bindings.is_empty() {
            return Err(Error::InvalidMapping);
        }
        let mut bindings = BTreeMap::new();
        for binding in input.bindings {
            if binding.reference.len() > OPENBAO_MAX_PATH_BYTES {
                return Err(Error::ResourceLimit);
            }
            let reference =
                SecretRef::parse(&binding.reference).map_err(|_| Error::InvalidMapping)?;
            if !valid_openbao_path(&binding.mount, 128)
                || !valid_openbao_path(&binding.path, OPENBAO_MAX_PATH_BYTES)
                || binding.field.is_empty()
                || binding.field.len() > 128
                || binding.field.chars().any(char::is_control)
            {
                return Err(Error::InvalidMapping);
            }
            let location = OpenBaoSecretLocation {
                mount: binding.mount,
                path: binding.path,
                field: binding.field,
            };
            if bindings.insert(reference, location).is_some() {
                return Err(Error::InvalidMapping);
            }
        }
        let credential_bytes = read_bootstrap_file(
            settings.credential_path(),
            OPENBAO_MAX_CREDENTIAL_BYTES,
            true,
        )?;
        let credentials: AppRoleCredentials =
            serde_json::from_slice(&credential_bytes).map_err(|_| Error::InvalidCredential)?;
        for value in [&credentials.role_id, &credentials.secret_id] {
            if value.is_empty()
                || value.len() > 4096
                || !value.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Error::InvalidCredential);
            }
        }
        let ca_bytes = read_bootstrap_file(settings.ca_cert_path(), OPENBAO_MAX_CA_BYTES, false)?;
        let client = build_http_client(&ca_bytes)?;
        Ok(Self {
            settings,
            bindings,
            credentials,
            ca_pem: ca_bytes.to_vec(),
            client,
        })
    }

    #[cfg(not(unix))]
    pub fn load(_config_file: &Path) -> Result<Self, Error> {
        Err(Error::UnsupportedPlatform)
    }

    pub fn settings(&self) -> &AgentOpenBaoSettings {
        &self.settings
    }
    pub fn bindings(&self) -> &BTreeMap<SecretRef, OpenBaoSecretLocation> {
        &self.bindings
    }
    pub fn ca_certificate_pem(&self) -> &[u8] {
        &self.ca_pem
    }
    pub fn http_client(&self) -> &Client {
        &self.client
    }
}

#[cfg(unix)]
fn read_bootstrap_file(
    path: &Path,
    max_bytes: usize,
    private: bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !path.is_absolute()
        || path
            .to_str()
            .is_none_or(|s| s.split('/').any(|part| matches!(part, "." | "..")))
    {
        return Err(Error::InvalidPath);
    }
    let before = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    let uid = rustix::process::geteuid().as_raw();
    validate_file_metadata(&before, uid, private)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC)
                .bits() as i32,
        )
        .open(path)
        .map_err(|_| Error::UnsafeFile)?;
    let opened = file.metadata().map_err(|_| Error::Io)?;
    validate_file_metadata(&opened, uid, private)?;
    if before.dev() != opened.dev() || before.ino() != opened.ino() {
        return Err(Error::UnsafeFile);
    }
    if opened.len() > max_bytes as u64 {
        return Err(Error::ResourceLimit);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > max_bytes {
        return Err(Error::ResourceLimit);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn validate_file_metadata(metadata: &fs::Metadata, uid: u32, private: bool) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o7777;
    let authority = if private {
        metadata.uid() == uid && mode == 0o600
    } else {
        (metadata.uid() == uid || metadata.uid() == 0) && mode & 0o022 == 0
    };
    if !metadata.is_file() || metadata.nlink() != 1 || !authority {
        return Err(Error::UnsafeFile);
    }
    Ok(())
}

#[cfg(unix)]
fn build_http_client(ca: &[u8]) -> Result<Client, Error> {
    let text = std::str::from_utf8(ca).map_err(|_| Error::InvalidCa)?;
    let mut inside_certificate = false;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match (inside_certificate, line) {
            (false, "-----BEGIN CERTIFICATE-----") => inside_certificate = true,
            (true, "-----END CERTIFICATE-----") => inside_certificate = false,
            (true, body)
                if body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) => {}
            _ => return Err(Error::InvalidCa),
        }
    }
    if inside_certificate {
        return Err(Error::InvalidCa);
    }
    let mut builder = Client::builder()
        .no_proxy()
        .https_only(true)
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_millis(
            fleet_domain::secret_preparation::SECRET_REQUEST_TIMEOUT_MS,
        ))
        .connect_timeout(Duration::from_millis(
            fleet_domain::secret_preparation::SECRET_REQUEST_TIMEOUT_MS,
        ));
    let mut count = 0;
    for item in rustls_pemfile::read_all(&mut std::io::Cursor::new(ca)) {
        let rustls_pemfile::Item::X509Certificate(certificate) =
            item.map_err(|_| Error::InvalidCa)?
        else {
            return Err(Error::InvalidCa);
        };
        count += 1;
        if count > 8 {
            return Err(Error::InvalidCa);
        }
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_der(certificate.as_ref()).map_err(|_| Error::InvalidCa)?,
        );
    }
    if count == 0 {
        return Err(Error::InvalidCa);
    }
    builder.build().map_err(|_| Error::InvalidCa)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

    const CA: &str = include_str!("../tests/fixtures/openbao-ca.pem");
    const ROLE: &str = "synthetic-bootstrap-role";
    const SECRET: &str = "synthetic-bootstrap-secret";

    fn private(path: &Path, value: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, value).unwrap();
    }

    struct Fixture {
        dir: tempfile::TempDir,
        config: std::path::PathBuf,
        credential: std::path::PathBuf,
        ca: std::path::PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("provider.json");
            let credential = dir.path().join("credential.json");
            let ca = dir.path().join("ca.pem");
            private(
                &credential,
                serde_json::to_string(&json!({"role_id":ROLE,"secret_id":SECRET}))
                    .unwrap()
                    .as_bytes(),
            );
            private(&ca, CA.as_bytes());
            private(&config, serde_json::to_string(&json!({
                "kind":"openbao_kv_v2","origin":"https://localhost:38200","auth_mount":"approle",
                "credential_file":credential,"ca_cert_file":ca,
                "bindings":[{"reference":"secret://app/key","mount":"kv","path":"app/config","field":"api.key"}]
            })).unwrap().as_bytes());
            Self {
                dir,
                config,
                credential,
                ca,
            }
        }
        fn change_config(&self, f: impl FnOnce(&mut serde_json::Value)) {
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&self.config).unwrap()).unwrap();
            f(&mut value);
            fs::write(&self.config, serde_json::to_vec(&value).unwrap()).unwrap();
        }
    }

    #[test]
    fn openbao_bootstrap_reads_once_and_redacts_all_diagnostics() {
        let f = Fixture::new();
        let bootstrap = OpenBaoBootstrap::load(&f.config).unwrap();
        assert_eq!(&**bootstrap.credentials.role_id, ROLE);
        assert_eq!(&**bootstrap.credentials.secret_id, SECRET);
        assert_eq!(bootstrap.settings().origin(), "https://localhost:38200");
        let r = SecretRef::parse("secret://app/key").unwrap();
        let location = bootstrap.bindings().get(&r).unwrap();
        assert_eq!(
            (location.mount(), location.path(), location.field()),
            ("kv", "app/config", "api.key")
        );
        assert!(
            bootstrap
                .bindings()
                .get(&SecretRef::parse("secret://app/unknown").unwrap())
                .is_none()
        );
        fs::write(
            &f.credential,
            br#"{"role_id":"changed","secret_id":"changed"}"#,
        )
        .unwrap();
        fs::remove_file(&f.ca).unwrap();
        assert_eq!(&**bootstrap.credentials.secret_id, SECRET);
        assert_eq!(bootstrap.ca_certificate_pem(), CA.as_bytes());
        let debug = format!("{bootstrap:?} {:?} {location:?}", bootstrap.credentials);
        for raw in [ROLE, SECRET, "credential.json", "app/config", "api.key"] {
            assert!(!debug.contains(raw));
        }
    }

    #[test]
    fn openbao_bootstrap_rejects_unknown_duplicate_and_invalid_mappings() {
        for case in 0..7 {
            let f = Fixture::new();
            f.change_config(|v| match case {
                0 => {
                    v["raw_secret"] = json!(SECRET);
                }
                1 => {
                    v["bindings"][0]["reference"] = json!("secret://app/key?token=raw");
                }
                2 => {
                    let b = v["bindings"][0].clone();
                    v["bindings"].as_array_mut().unwrap().push(b);
                }
                3 => {
                    v["bindings"][0]["path"] = json!("../config");
                }
                4 => {
                    v["bindings"][0]["field"] = json!("");
                }
                5 => {
                    v["bindings"][0]["endpoint"] = json!("https://elsewhere.invalid");
                }
                _ => {
                    v["kind"] = json!("vault");
                }
            });
            let e = OpenBaoBootstrap::load(&f.config).unwrap_err();
            assert!(!format!("{e:?} {e}").contains(SECRET));
        }
    }

    #[test]
    fn openbao_bootstrap_rejects_config_or_credentials_with_unsafe_modes_and_links() {
        for config in [false, true] {
            for case in 0..4 {
                let f = Fixture::new();
                let path = if config { &f.config } else { &f.credential };
                match case {
                    0 => fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap(),
                    1 => {
                        let moved = f.dir.path().join("moved");
                        fs::rename(path, &moved).unwrap();
                        symlink(moved, path).unwrap();
                    }
                    2 => fs::hard_link(path, f.dir.path().join("hardlink")).unwrap(),
                    _ => {
                        fs::remove_file(path).unwrap();
                        assert!(
                            std::process::Command::new("mkfifo")
                                .args(["-m", "600"])
                                .arg(path)
                                .status()
                                .unwrap()
                                .success()
                        );
                    }
                }
                assert_eq!(
                    OpenBaoBootstrap::load(&f.config).unwrap_err(),
                    Error::UnsafeFile
                );
            }
        }
    }

    #[test]
    fn openbao_bootstrap_rejects_oversize_inputs_malformed_and_private_key_ca() {
        for case in 0..7 {
            let f = Fixture::new();
            match case {
                0 => fs::write(&f.config, vec![b'x'; OPENBAO_MAX_CONFIG_BYTES + 1]).unwrap(),
                1 => {
                    fs::write(&f.credential, vec![b'x'; OPENBAO_MAX_CREDENTIAL_BYTES + 1]).unwrap()
                }
                2 => fs::write(&f.ca, vec![b'x'; OPENBAO_MAX_CA_BYTES + 1]).unwrap(),
                3 => fs::write(
                    &f.credential,
                    format!(
                        r#"{{"role_id":"{}","secret_id":"{}","token":"{}"}}"#,
                        ROLE, SECRET, SECRET
                    ),
                )
                .unwrap(),
                4 => fs::write(&f.credential, br#"{"role_id":"","secret_id":"x"}"#).unwrap(),
                5 => fs::write(
                    &f.ca,
                    format!(
                        "{CA}\n-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n"
                    ),
                )
                .unwrap(),
                _ => fs::write(
                    &f.ca,
                    "-----BEGIN CERTIFICATE-----\nYg==\n-----END CERTIFICATE-----\n",
                )
                .unwrap(),
            }
            let e = OpenBaoBootstrap::load(&f.config).unwrap_err();
            if case < 3 {
                assert_eq!(e, Error::ResourceLimit);
            } else if case >= 5 {
                assert_eq!(e, Error::InvalidCa);
            } else {
                assert_eq!(e, Error::InvalidCredential);
            }
            assert!(!format!("{e:?} {e}").contains(SECRET));
        }
    }

    #[test]
    fn openbao_bootstrap_bounds_binding_count_and_reference_length() {
        for count in [false, true] {
            let f = Fixture::new();
            f.change_config(|v| {
                if count {
                    v["bindings"] = json!((0..257).map(|i| json!({"reference":format!("secret://app/{i}"),"mount":"kv","path":"app","field":"key"})).collect::<Vec<_>>());
                } else { v["bindings"][0]["reference"] = json!(format!("secret://{}", "x".repeat(513))); }
            });
            assert_eq!(
                OpenBaoBootstrap::load(&f.config).unwrap_err(),
                Error::ResourceLimit
            );
        }
    }

    #[test]
    fn openbao_bootstrap_ca_rejects_non_certificate_material_even_when_parser_would_skip_it() {
        for suffix in [
            "\ntrailing=synthetic-bootstrap-secret\n",
            "\n  -----BEGIN PRIVATE KEY-----\nc2VjcmV0\n  -----END PRIVATE KEY-----\n",
        ] {
            let f = Fixture::new();
            fs::write(&f.ca, format!("{CA}{suffix}")).unwrap();
            assert_eq!(
                OpenBaoBootstrap::load(&f.config).unwrap_err(),
                Error::InvalidCa
            );
        }
    }

    #[test]
    fn openbao_bootstrap_public_ca_and_owner_policy_fail_closed() {
        let f = Fixture::new();
        let metadata = fs::metadata(&f.credential).unwrap();
        let current_uid = rustix::process::geteuid().as_raw();
        assert_eq!(
            validate_file_metadata(&metadata, current_uid + 1, true),
            Err(Error::UnsafeFile)
        );
        for case in 0..3 {
            let f = Fixture::new();
            match case {
                0 => fs::set_permissions(&f.ca, fs::Permissions::from_mode(0o666)).unwrap(),
                1 => {
                    let moved = f.dir.path().join("original-ca");
                    fs::rename(&f.ca, &moved).unwrap();
                    symlink(moved, &f.ca).unwrap();
                }
                _ => fs::hard_link(&f.ca, f.dir.path().join("linked-ca")).unwrap(),
            }
            assert_eq!(
                OpenBaoBootstrap::load(&f.config).unwrap_err(),
                Error::UnsafeFile
            );
        }
    }
}

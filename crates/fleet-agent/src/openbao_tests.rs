//! Owned local TLS fault server; observations contain counts/booleans, never request bodies.
use super::*;
use fleet_application::delivery::ExecutionAdmission;
use fleet_application::secret_preparation::*;
use fleet_domain::secret_preparation::{SECRET_MAX_RESPONSE_BYTES, SecretPreparationObservation};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio_rustls::rustls;

const TOKEN: &str = "synthetic-service-token-not-a-real-secret";
const ROLE: &str = "synthetic-role";
const SECRET_ID: &str = "synthetic-secret-id";

struct Reply {
    status: u16,
    body: Vec<u8>,
    chunked: bool,
    delay_ms: u64,
    disconnect: bool,
    redirect: bool,
}

impl Reply {
    fn auth() -> Self {
        Self::json(
            serde_json::json!({"auth":{"client_token":TOKEN,"lease_duration":60,"token_type":"service","renewable":true}}),
        )
    }
    fn json(value: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: serde_json::to_vec(&value).unwrap(),
            chunked: false,
            delay_ms: 0,
            disconnect: false,
            redirect: false,
        }
    }
    fn revoked() -> Self {
        Self {
            status: 204,
            ..Self::json(serde_json::Value::Null)
        }
    }
}

#[derive(Default, Clone)]
struct Observation {
    auth: bool,
    revoke: bool,
    read: bool,
    login_body_valid: bool,
    token_header_valid: bool,
}

struct TlsFixture {
    _dir: tempfile::TempDir,
    config: std::path::PathBuf,
    ca: std::path::PathBuf,
    origin: String,
    observations: Arc<Mutex<Vec<Observation>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

fn private(path: &Path, body: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(body).unwrap();
}

impl TlsFixture {
    fn new(replies: Vec<Reply>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("server.pem");
        let key = dir.path().join("server.key");
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&ca)
            .output()
            .unwrap();
        assert!(output.status.success(), "TLS fixture generation failed");
        let certificates = rustls_pemfile::certs(&mut std::io::Cursor::new(fs::read(&ca).unwrap()))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(fs::read(&key).unwrap()))
            .unwrap()
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let observations = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, stopped, server) = (
            Arc::clone(&observations),
            Arc::clone(&stop),
            Arc::new(config),
        );
        let redirect_origin = origin.clone();
        let worker = std::thread::spawn(move || {
            let started = Instant::now();
            let mut replies = VecDeque::from(replies);
            while !stopped.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(20) {
                let socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(3));
                        continue;
                    }
                    Err(_) => break,
                };
                // BSD may inherit the nonblocking listener flag on accepted sockets.
                let _ = socket.set_nonblocking(false);
                let _ = socket.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = socket.set_write_timeout(Some(Duration::from_secs(1)));
                let connection = rustls::ServerConnection::new(Arc::clone(&server)).unwrap();
                let mut stream = rustls::StreamOwned::new(connection, socket);
                let Some(observation) = read_request(&mut stream) else {
                    continue;
                };
                seen.lock().unwrap().push(observation);
                let mut reply = replies.pop_front().unwrap_or(Reply {
                    status: 503,
                    ..Reply::revoked()
                });
                if reply.disconnect {
                    continue;
                }
                if reply.delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(reply.delay_ms));
                }
                if reply.status == 204 {
                    reply.body.clear();
                }
                let mut head = format!(
                    "HTTP/1.1 {} Fixture\r\nConnection: close\r\nContent-Type: application/json\r\n",
                    reply.status
                );
                if reply.redirect {
                    head.push_str(&format!("Location: {redirect_origin}/redirect-target\r\n"));
                }
                head.push_str(&if reply.chunked {
                    "Transfer-Encoding: chunked\r\n\r\n".into()
                } else {
                    format!("Content-Length: {}\r\n\r\n", reply.body.len())
                });
                if stream.write_all(head.as_bytes()).is_err() {
                    continue;
                }
                if reply.chunked {
                    for chunk in reply.body.chunks(2048) {
                        if write!(stream, "{:x}\r\n", chunk.len())
                            .and_then(|_| stream.write_all(chunk))
                            .and_then(|_| stream.write_all(b"\r\n"))
                            .is_err()
                        {
                            break;
                        }
                    }
                    let _ = stream.write_all(b"0\r\n\r\n");
                } else {
                    let _ = stream.write_all(&reply.body);
                }
                let _ = stream.flush();
            }
        });
        let credential = dir.path().join("credential.json");
        private(
            &credential,
            serde_json::to_string(&serde_json::json!({"role_id":ROLE,"secret_id":SECRET_ID}))
                .unwrap()
                .as_bytes(),
        );
        let config = dir.path().join("provider.json");
        private(&config,serde_json::to_string(&serde_json::json!({
            "kind":"openbao_kv_v2","origin":origin,"auth_mount":"approle","credential_file":credential,"ca_cert_file":ca,
            "bindings":[{"reference":"secret://app/key","mount":"kv","path":"app/config","field":"token"},
                {"reference":"secret://app/region","mount":"kv","path":"app/config","field":"region"},
                {"reference":"secret://app/alias","mount":"kv","path":"app/config","field":"token"}]
        })).unwrap().as_bytes());
        Self {
            _dir: dir,
            config,
            ca,
            origin,
            observations,
            stop,
            worker: Some(worker),
        }
    }
    fn operation(&self) -> OpenBaoPreparation {
        OpenBaoPreparation::new(Arc::new(OpenBaoBootstrap::load(&self.config).unwrap()))
    }
    fn seen(&self) -> Vec<Observation> {
        self.observations.lock().unwrap().clone()
    }
}

impl Drop for TlsFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

fn read_request(
    stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
) -> Option<Observation> {
    let mut bytes = Vec::new();
    while bytes.len() < 16384 && !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).ok()?;
        bytes.push(byte[0]);
    }
    if !bytes.ends_with(b"\r\n\r\n") {
        return None;
    }
    let headers = String::from_utf8(bytes).ok()?;
    let length = headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    if length > 32768 {
        return None;
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    let line = headers.lines().next()?;
    let auth = line.starts_with("POST /v1/auth/approle/login ");
    let revoke = line.starts_with("POST /v1/auth/token/revoke-self ");
    let read = line.starts_with("GET /v1/kv/data/app/config ");
    let token = headers.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("x-vault-token"))
            .map(|(_, v)| v.trim())
    });
    let login_body_valid = auth
        && serde_json::from_slice::<serde_json::Value>(&body)
            .is_ok_and(|v| v["role_id"] == ROLE && v["secret_id"] == SECRET_ID);
    Some(Observation {
        auth,
        revoke,
        read,
        login_body_valid,
        token_header_valid: if auth {
            token.is_none()
        } else {
            token == Some(TOKEN)
        },
    })
}

struct Clock {
    start: Instant,
    cancelled: AtomicBool,
}
impl Clock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            cancelled: AtomicBool::new(false),
        }
    }
}
impl SecretPreparationControl for Clock {
    fn observe(&self) -> SecretPreparationObservation {
        SecretPreparationObservation {
            now_ms: self.start.elapsed().as_millis() as u64,
            cancelled: self.cancelled.load(Ordering::Acquire),
        }
    }
}
fn run(p: &mut OpenBaoPreparation) -> Result<SecretPreparationOutcome<()>, SecretPreparationError> {
    prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &[],
            task_remaining_ms: 60_000,
        },
        p,
        &Clock::new(),
        |_| Ok(()),
    )
}

#[test]
fn openbao_owned_tls_fixture_handshake_accepts_its_public_certificate() {
    let f = TlsFixture::new(vec![Reply::revoked()]);
    let bootstrap = OpenBaoBootstrap::load(&f.config).unwrap();
    // This diagnostic uses only a synthetic localhost GET, without credentials.
    let response = bootstrap
        .http_client()
        .get(&f.origin)
        .send()
        .expect("owned TLS fixture handshake");
    assert_eq!(response.status().as_u16(), 204);
}

#[test]
fn openbao_transport_authenticates_once_and_confirms_revoke_with_scoped_headers() {
    let f = TlsFixture::new(vec![Reply::auth(), Reply::revoked()]);
    let mut p = f.operation();
    assert!(matches!(
        run(&mut p).unwrap(),
        SecretPreparationOutcome::Ready(_)
    ));
    let seen = f.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].auth && seen[0].login_body_valid && seen[0].token_header_valid);
    assert!(seen[1].revoke && seen[1].token_header_valid);
    assert!(!format!("{p:?}").contains(TOKEN));
    assert!(
        run(&mut p).is_err(),
        "one operation must never authenticate twice"
    );
    assert_eq!(f.seen().len(), 2);
}

#[test]
fn openbao_transport_denies_unknown_refs_without_requests() {
    let f = TlsFixture::new(vec![]);
    let mut p = f.operation();
    let refs = [SecretRef::parse("secret://app/unknown").unwrap()];
    let e = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &refs,
            task_remaining_ms: 60_000,
        },
        &mut p,
        &Clock::new(),
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(e.failure, Failure::Denied);
    assert!(f.seen().is_empty());
}

#[test]
fn openbao_transport_unknown_login_never_retries_or_reports_revocation() {
    let mut reply = Reply::auth();
    reply.disconnect = true;
    let f = TlsFixture::new(vec![reply]);
    let e = run(&mut f.operation()).unwrap_err();
    assert_eq!(e.failure, Failure::Transport);
    assert_eq!(e.cleanup, SecretCleanupStatus::NoKnownToken);
    assert_eq!(f.seen().len(), 1);
}

#[test]
fn openbao_transport_captures_late_issued_token_for_cleanup_after_cancel() {
    let mut reply = Reply::auth();
    reply.delay_ms = 200;
    let f = TlsFixture::new(vec![reply, Reply::revoked()]);
    let clock = Arc::new(Clock::new());
    let cancel_clock = Arc::clone(&clock);
    let observations = Arc::clone(&f.observations);
    let cancel = std::thread::spawn(move || {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(3) {
            if !observations.lock().unwrap().is_empty() {
                cancel_clock.cancelled.store(true, Ordering::Release);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let e = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &[],
            task_remaining_ms: 60_000,
        },
        &mut f.operation(),
        clock.as_ref(),
        |_| Ok(()),
    )
    .unwrap_err();
    cancel.join().unwrap();
    assert_eq!(e.failure, Failure::Cancelled);
    assert_eq!(e.cleanup, SecretCleanupStatus::Confirmed);
    assert_eq!(f.seen().len(), 2);
}

#[test]
fn openbao_transport_rejects_ttl_and_revoke_failures_without_ready_payload() {
    for ttl in [0, 34, 121] {
        let f = TlsFixture::new(vec![
            Reply::json(
                serde_json::json!({"auth":{"client_token":TOKEN,"lease_duration":ttl,"token_type":"service"}}),
            ),
            Reply::revoked(),
        ]);
        let e = run(&mut f.operation()).unwrap_err();
        assert_eq!(e.failure, Failure::Authentication);
        assert_eq!(e.cleanup, SecretCleanupStatus::Confirmed);
        assert_eq!(f.seen().len(), 2);
    }
    let f = TlsFixture::new(vec![
        Reply::auth(),
        Reply {
            status: 403,
            ..Reply::revoked()
        },
        Reply {
            status: 403,
            ..Reply::revoked()
        },
    ]);
    let e = run(&mut f.operation()).unwrap_err();
    assert_eq!(e.failure, Failure::RevokeUnconfirmed);
    assert_eq!(e.cleanup, SecretCleanupStatus::Unconfirmed);
    assert_eq!(f.seen().len(), 3);
}

#[test]
fn openbao_transport_rejects_redirect_bad_json_and_bounded_or_chunked_bodies() {
    for case in 0..5 {
        let mut reply = Reply::auth();
        match case {
            0 => {
                reply.status = 307;
                reply.redirect = true;
            }
            1 => reply.body = b"{malformed".to_vec(),
            2 => reply.body = vec![b'x'; SECRET_MAX_RESPONSE_BYTES + 1],
            3 => {
                reply.body = vec![b'x'; SECRET_MAX_RESPONSE_BYTES + 1];
                reply.chunked = true;
            }
            _ => reply.status = 503,
        }
        let f = TlsFixture::new(vec![reply]);
        let e = run(&mut f.operation()).unwrap_err();
        assert_eq!(
            e.failure,
            match case {
                0 | 4 => Failure::Transport,
                1 => Failure::Authentication,
                _ => Failure::ResourceLimit,
            }
        );
        assert_eq!(f.seen().len(), 1);
        assert!(!format!("{e:?} {e}").contains(TOKEN));
    }
}

#[test]
fn openbao_transport_rejects_wrong_hostname_and_wrong_ca_before_auth_http() {
    for wrong_hostname in [false, true] {
        let f = TlsFixture::new(vec![]);
        if wrong_hostname {
            let mut config: serde_json::Value =
                serde_json::from_slice(&fs::read(&f.config).unwrap()).unwrap();
            config["origin"] =
                serde_json::Value::String(f.origin.replace("localhost", "127.0.0.1"));
            fs::write(&f.config, serde_json::to_vec(&config).unwrap()).unwrap();
        } else {
            fs::write(&f.ca, include_str!("../tests/fixtures/openbao-ca.pem")).unwrap();
        }
        let e = run(&mut f.operation()).unwrap_err();
        assert_eq!(e.failure, Failure::Transport);
        assert!(f.seen().is_empty());
    }
}

#[test]
fn openbao_transport_classifies_auth_status_and_unknown_revoke_without_retry() {
    for status in [401, 403, 404, 429, 500] {
        let f = TlsFixture::new(vec![Reply {
            status,
            ..Reply::auth()
        }]);
        let e = run(&mut f.operation()).unwrap_err();
        assert_eq!(
            e.failure,
            if status < 429 {
                Failure::Authentication
            } else {
                Failure::Transport
            }
        );
        assert_eq!(f.seen().len(), 1);
    }
    let f = TlsFixture::new(vec![
        Reply::auth(),
        Reply {
            disconnect: true,
            ..Reply::revoked()
        },
        Reply {
            status: 403,
            ..Reply::revoked()
        },
    ]);
    let e = run(&mut f.operation()).unwrap_err();
    assert_eq!(e.failure, Failure::RevokeUnconfirmed);
    assert_eq!(e.cleanup, SecretCleanupStatus::Unconfirmed);
    assert_eq!(f.seen().len(), 3);
}

#[test]
fn openbao_transport_header_stall_ends_at_request_deadline() {
    let f = TlsFixture::new(vec![Reply {
        delay_ms: 5_000,
        ..Reply::auth()
    }]);
    let mut operation = f.operation();
    let started = Instant::now();
    let e = run(&mut operation).unwrap_err();
    assert_eq!(e.failure, Failure::DeadlineExceeded);
    assert_eq!(e.cleanup, SecretCleanupStatus::NoKnownToken);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "stalled request waited for server response"
    );
    assert_eq!(f.seen().len(), 1);
}

struct LiveCapture {
    inner: OpenBaoPreparation,
    issued: Option<Zeroizing<String>>,
    allowed_before_revoke: bool,
}
impl SecretPreparationProvider for LiveCapture {
    fn validate_references(&self, refs: &[SecretRef]) -> Result<(), Failure> {
        self.inner.validate_references(refs)
    }
    fn authenticate(&mut self, context: &SecretOperationContext<'_>) -> Result<(), Failure> {
        self.inner.authenticate(context)?;
        self.issued = self.inner.token.clone();
        let response = self
            .inner
            .bootstrap
            .http_client()
            .get("https://localhost:38200/v1/kv/data/fleet/allowed")
            .header("X-Vault-Token", self.inner.token_header()?)
            .send()
            .map_err(|_| Failure::Transport)?;
        self.allowed_before_revoke = response.status().as_u16() == 200;
        Ok(())
    }
    fn resolve(
        &mut self,
        reference: &SecretRef,
        context: &SecretOperationContext<'_>,
    ) -> Result<ResolvedSecret, Failure> {
        self.inner.resolve(reference, context)
    }
    fn revoke(
        &mut self,
        context: &SecretOperationContext<'_>,
    ) -> Result<SecretRevokeOutcome, Failure> {
        self.inner.revoke(context)
    }
}

#[test]
#[ignore = "requires the owned HTTPS OpenBao fixture in target/openbao-rehearsal"]
fn openbao_live_approle_issues_fresh_service_tokens_and_confirms_actual_revocation() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal")
        .canonicalize()
        .unwrap();
    let owner: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("owner.json")).unwrap()).unwrap();
    assert_eq!(owner["purpose"], "fleet-openbao-rehearsal");
    assert_eq!(owner["uid"], rustix::process::geteuid().as_raw());
    let bootstrap =
        Arc::new(OpenBaoBootstrap::load(&root.join("provider/agent-a-config.json")).unwrap());
    assert_eq!(bootstrap.settings().origin(), "https://localhost:38200");

    let mut previous: Option<Zeroizing<String>> = None;
    for _ in 0..2 {
        let mut capture = LiveCapture {
            inner: OpenBaoPreparation::new(Arc::clone(&bootstrap)),
            issued: None,
            allowed_before_revoke: false,
        };
        let ready = prepare_started_secret_task(
            SecretPreparationRequest {
                admission: ExecutionAdmission::New,
                mode: SecretPreparationMode::Execute,
                references: &[],
                task_remaining_ms: 60_000,
            },
            &mut capture,
            &Clock::new(),
            |_| Ok(()),
        )
        .unwrap();
        assert!(matches!(ready, SecretPreparationOutcome::Ready(_)));
        assert!(capture.allowed_before_revoke);
        assert!(capture.inner.token.is_none());
        let issued = capture.issued.take().unwrap();
        assert!(
            previous
                .as_ref()
                .is_none_or(|old| old.as_str() != issued.as_str()),
            "token reused across preparations"
        );
        let mut header = reqwest::header::HeaderValue::from_str(&issued).unwrap();
        header.set_sensitive(true);
        let denied = bootstrap
            .http_client()
            .get("https://localhost:38200/v1/kv/data/fleet/allowed")
            .header("X-Vault-Token", header)
            .send()
            .unwrap();
        assert_eq!(
            denied.status().as_u16(),
            403,
            "revoked token retained KV authority"
        );
        previous = Some(issued);
    }
}

#[test]
#[ignore = "requires the owned OpenBao fixture; verifies actual 5s SecretID and 60s token expiry"]
fn openbao_live_secret_id_expiry_and_unconfirmed_revoke_leave_only_bounded_token_authority() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal")
        .canonicalize()
        .unwrap();
    let helper = root.join("lifetime_fixture.py");
    let prepared = std::process::Command::new("python3")
        .arg(&helper)
        .arg("prepare")
        .output()
        .unwrap();
    assert!(
        prepared.status.success(),
        "owned lifetime fixture setup failed"
    );
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let bootstrap =
            Arc::new(OpenBaoBootstrap::load(&root.join("provider/lifetime-config.json")).unwrap());
        let mut capture = LiveCapture {
            inner: OpenBaoPreparation::new(Arc::clone(&bootstrap)),
            issued: None,
            allowed_before_revoke: false,
        };
        let started = Instant::now();
        let failure = prepare_started_secret_task(
            SecretPreparationRequest {
                admission: ExecutionAdmission::New,
                mode: SecretPreparationMode::Execute,
                references: &[],
                task_remaining_ms: 60_000,
            },
            &mut capture,
            &Clock::new(),
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(failure.failure, Failure::RevokeUnconfirmed);
        assert_eq!(failure.cleanup, SecretCleanupStatus::Unconfirmed);
        assert!(capture.allowed_before_revoke);
        let token = capture.issued.take().unwrap();
        std::thread::sleep(Duration::from_secs(6));
        let expired_secret_id =
            run(&mut OpenBaoPreparation::new(Arc::clone(&bootstrap))).unwrap_err();
        assert_eq!(expired_secret_id.failure, Failure::Authentication);
        let status = || {
            let mut header = reqwest::header::HeaderValue::from_str(&token).unwrap();
            header.set_sensitive(true);
            bootstrap
                .http_client()
                .get("https://localhost:38200/v1/kv/data/fleet/allowed")
                .header("X-Vault-Token", header)
                .send()
                .unwrap()
                .status()
                .as_u16()
        };
        assert_eq!(
            status(),
            200,
            "SecretID expiry incorrectly revoked an issued token"
        );
        loop {
            match status() {
                403 => break,
                200 => {}
                _ => panic!("unexpected lifetime observation status"),
            }
            assert!(
                started.elapsed() < Duration::from_secs(70),
                "issued token exceeded its server hard TTL"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(
            started.elapsed() >= Duration::from_secs(50),
            "issued token lost authority before its independent lifetime"
        );
    }));
    let removed = std::process::Command::new("python3")
        .arg(&helper)
        .arg("cleanup")
        .output()
        .unwrap();
    assert!(
        removed.status.success(),
        "owned lifetime fixture cleanup failed"
    );
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

fn kv(version: u64, token: serde_json::Value, region: serde_json::Value) -> Reply {
    Reply::json(
        serde_json::json!({"data":{"data":{"token":token,"region":region},"metadata":{"version":version,"deletion_time":"","destroyed":false}}}),
    )
}

fn kv_prepare(
    p: &mut OpenBaoPreparation,
    names: &[&str],
) -> Result<Vec<String>, SecretPreparationError> {
    let references = names
        .iter()
        .map(|s| SecretRef::parse(format!("secret://app/{s}")).unwrap())
        .collect::<Vec<_>>();
    let clock = Clock::new();
    let result = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &references,
            task_remaining_ms: 60_000,
        },
        p,
        &clock,
        |values| {
            Ok(references
                .iter()
                .map(|r| values[r].expose_secret_for_rendering().to_owned())
                .collect())
        },
    )?;
    let SecretPreparationOutcome::Ready(ready) = result else {
        panic!("expected prepared KV")
    };
    ready
        .into_for_apply(clock.observe())
        .map_err(|failure| SecretPreparationError {
            failure,
            cleanup: SecretCleanupStatus::Confirmed,
        })
}

#[test]
fn openbao_kv_reads_one_path_snapshot_for_multiple_refs_and_aliases() {
    let f = TlsFixture::new(vec![
        Reply::auth(),
        kv(1, "snapshot-one".into(), "north".into()),
        Reply::revoked(),
    ]);
    let mut p = f.operation();
    let values = kv_prepare(&mut p, &["key", "region", "alias"]).unwrap();
    assert_eq!(values, ["snapshot-one", "north", "snapshot-one"]);
    let seen = f.seen();
    assert_eq!(seen.len(), 3);
    assert!(seen[1].read && seen[1].token_header_valid);
    assert!(!format!("{p:?}").contains("snapshot-one"));
    assert!(p.snapshots.is_empty());
    assert_eq!(p.material_budget.used_bytes(), 0);
}

#[test]
fn openbao_kv_new_preparation_reads_latest_without_cross_job_cache() {
    let f = TlsFixture::new(vec![
        Reply::auth(),
        kv(1, "first-version".into(), "north".into()),
        Reply::revoked(),
        Reply::auth(),
        kv(2, "second-version".into(), "south".into()),
        Reply::revoked(),
    ]);
    let bootstrap = Arc::new(OpenBaoBootstrap::load(&f.config).unwrap());
    assert_eq!(
        kv_prepare(
            &mut OpenBaoPreparation::new(Arc::clone(&bootstrap)),
            &["key"]
        )
        .unwrap(),
        ["first-version"]
    );
    assert_eq!(
        kv_prepare(&mut OpenBaoPreparation::new(bootstrap), &["key"]).unwrap(),
        ["second-version"]
    );
    assert_eq!(f.seen().iter().filter(|r| r.read).count(), 2);
}

#[test]
fn openbao_kv_denies_missing_deleted_destroyed_type_and_oversize_without_empty_fallback() {
    for case in 0..8 {
        let mut response = kv(1, "valid".into(), "north".into());
        match case {
            0 => response.status = 403,
            1 => response.status = 404,
            2..=5 => {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                match case {
                    2 => {
                        body["data"]["metadata"]["destroyed"] = true.into();
                    }
                    3 => {
                        body["data"]["metadata"]["deletion_time"] = "2026-01-01T00:00:00Z".into();
                    }
                    4 => {
                        body["data"]["data"]
                            .as_object_mut()
                            .unwrap()
                            .remove("token");
                    }
                    _ => {
                        body["data"]["data"]["token"] = 42.into();
                    }
                }
                response.body = serde_json::to_vec(&body).unwrap();
            }
            6 => response = kv(1, "x".repeat(16385).into(), "north".into()),
            _ => response.body = b"{malformed".to_vec(),
        }
        let f = TlsFixture::new(vec![Reply::auth(), response, Reply::revoked()]);
        let error = kv_prepare(&mut f.operation(), &["key"]).unwrap_err();
        assert_eq!(
            error.failure,
            match case {
                0 => Failure::Denied,
                1..=4 => Failure::NotFound,
                6 => Failure::ResourceLimit,
                _ => Failure::InvalidValue,
            }
        );
        assert_eq!(error.cleanup, SecretCleanupStatus::Confirmed);
        assert_eq!(f.seen().iter().filter(|o| o.read).count(), 1);
    }
}

#[test]
fn openbao_kv_unrequested_non_string_field_does_not_invalidate_mapped_string() {
    let f = TlsFixture::new(vec![
        Reply::auth(),
        kv(
            1,
            "only-token".into(),
            serde_json::json!({"unrequested":"object"}),
        ),
        Reply::revoked(),
    ]);
    assert_eq!(
        kv_prepare(&mut f.operation(), &["key"]).unwrap(),
        ["only-token"]
    );
}

#[test]
fn openbao_kv_empty_string_is_a_real_value_and_duplicate_or_invalid_version_is_rejected() {
    let f = TlsFixture::new(vec![
        Reply::auth(),
        kv(1, "".into(), "north".into()),
        Reply::revoked(),
    ]);
    assert_eq!(kv_prepare(&mut f.operation(), &["key"]).unwrap(), [""]);
    for duplicate in [false, true] {
        let response = if duplicate {
            Reply { body:br#"{"data":{"data":{"token":"one","token":"two"},"metadata":{"version":1,"deletion_time":"","destroyed":false}}}"#.to_vec(),..Reply::auth() }
        } else {
            kv(0, "bad-version".into(), "north".into())
        };
        let f = TlsFixture::new(vec![Reply::auth(), response, Reply::revoked()]);
        assert_eq!(
            kv_prepare(&mut f.operation(), &["key"])
                .unwrap_err()
                .failure,
            Failure::InvalidValue
        );
    }
}

#[test]
fn openbao_kv_body_limits_and_http_failures_keep_snapshot_empty_and_revoke_token() {
    for case in 0..4 {
        let response = match case {
            0 => Reply {
                body: vec![b'x'; SECRET_MAX_RESPONSE_BYTES + 1],
                ..Reply::auth()
            },
            1 => Reply {
                body: vec![b'x'; SECRET_MAX_RESPONSE_BYTES + 1],
                chunked: true,
                ..Reply::auth()
            },
            2 => Reply {
                status: 401,
                ..Reply::auth()
            },
            _ => Reply {
                status: 503,
                ..Reply::auth()
            },
        };
        let f = TlsFixture::new(vec![Reply::auth(), response, Reply::revoked()]);
        let mut operation = f.operation();
        let error = kv_prepare(&mut operation, &["key"]).unwrap_err();
        assert_eq!(
            error.failure,
            match case {
                0 | 1 => Failure::ResourceLimit,
                2 => Failure::Authentication,
                _ => Failure::Transport,
            }
        );
        assert_eq!(error.cleanup, SecretCleanupStatus::Confirmed);
        assert!(operation.snapshots.is_empty());
        assert_eq!(operation.material_budget.used_bytes(), 0);
    }
}

#[test]
fn openbao_kv_seventeen_requested_paths_fail_before_authentication() {
    let f = TlsFixture::new(vec![]);
    let mut input: serde_json::Value =
        serde_json::from_slice(&fs::read(&f.config).unwrap()).unwrap();
    input["bindings"]=serde_json::json!((0..17).map(|i| serde_json::json!({
        "reference":format!("secret://app/k{i}"),"mount":"kv","path":format!("path-{i}"),"field":"token"
    })).collect::<Vec<_>>());
    fs::write(&f.config, serde_json::to_vec(&input).unwrap()).unwrap();
    let names = (0..17).map(|i| format!("k{i}")).collect::<Vec<_>>();
    let names = names.iter().map(String::as_str).collect::<Vec<_>>();
    let error = kv_prepare(&mut f.operation(), &names).unwrap_err();
    assert_eq!(error.failure, Failure::ResourceLimit);
    assert_eq!(error.cleanup, SecretCleanupStatus::NotAttempted);
    assert!(f.seen().is_empty());
}

#[test]
fn openbao_kv_cancelled_read_does_not_use_auth_response_completion_budget() {
    let mut response = kv(1, "cancelled-value".into(), "north".into());
    response.delay_ms = 200;
    let f = TlsFixture::new(vec![Reply::auth(), response, Reply::revoked()]);
    let clock = Arc::new(Clock::new());
    let cancel_clock = Arc::clone(&clock);
    let observations = Arc::clone(&f.observations);
    let cancel = std::thread::spawn(move || {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(3) {
            if observations.lock().unwrap().iter().any(|o| o.read) {
                cancel_clock.cancelled.store(true, Ordering::Release);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let references = [SecretRef::parse("secret://app/key").unwrap()];
    let mut operation = f.operation();
    let error = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &references,
            task_remaining_ms: 60_000,
        },
        &mut operation,
        clock.as_ref(),
        |_| Err::<(), _>(Failure::InvalidValue),
    )
    .unwrap_err();
    cancel.join().unwrap();
    assert_eq!(error.failure, Failure::Cancelled);
    assert_eq!(error.cleanup, SecretCleanupStatus::Confirmed);
    assert_eq!(f.seen().len(), 3);
    assert!(operation.snapshots.is_empty());
}

#[test]
fn openbao_kv_preparation_rejects_render_amplification_and_revokes_before_return() {
    use fleet_domain::secret_preparation::SecretRenderBudget;
    use fleet_domain::{TemplateVariableValue, write_bounded_template_content};
    use std::collections::BTreeMap;
    let f = TlsFixture::new(vec![
        Reply::auth(),
        kv(1, "x".repeat(16 * 1024).into(), "north".into()),
        Reply::revoked(),
    ]);
    let reference = SecretRef::parse("secret://app/key").unwrap();
    let references = [reference.clone()];
    let variables = BTreeMap::from([("token".into(), TemplateVariableValue::SecretRef(reference))]);
    let template = "{{token}}".repeat(65);
    let mut operation = f.operation();
    let error = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &references,
            task_remaining_ms: 60_000,
        },
        &mut operation,
        &Clock::new(),
        |values| {
            let mut bytes = Zeroizing::new(String::new());
            let mut budget = SecretRenderBudget::default();
            let length = write_bounded_template_content(
                &template,
                &variables,
                budget.remaining_file_bytes(),
                |reference| {
                    values
                        .get(reference)
                        .map(|v| v.expose_secret_for_rendering())
                        .ok_or(fleet_domain::TemplateSecretResolutionFailure::NotFound)
                },
                |part| {
                    bytes.push_str(part);
                    Ok(())
                },
            )
            .map_err(|_| Failure::ResourceLimit)?;
            budget.commit_file(length)?;
            Ok(bytes)
        },
    )
    .unwrap_err();
    assert_eq!(error.failure, Failure::ResourceLimit);
    assert_eq!(error.cleanup, SecretCleanupStatus::Confirmed);
    assert_eq!(f.seen().len(), 3);
    assert!(operation.snapshots.is_empty());
}

#[test]
#[ignore = "requires the owned HTTPS OpenBao fixture and its two isolated AppRoles"]
fn openbao_live_kv_resolves_exact_expected_values_and_denies_other_approle() {
    use std::os::unix::fs::MetadataExt;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal")
        .canonicalize()
        .unwrap();
    let path = root.join("provider/provisioning.json");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .unwrap();
    let metadata = file.metadata().unwrap();
    assert!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.nlink() == 1
            && metadata.mode() & 0o7777 == 0o600
    );
    let mut body = Zeroizing::new(Vec::new());
    file.take(16385).read_to_end(&mut body).unwrap();
    assert!(body.len() <= 16384);
    #[derive(serde::Deserialize)]
    struct Expected {
        expected_token: Zeroizing<String>,
    }
    let expected: Expected = serde_json::from_slice(&body).unwrap();
    drop(body);
    let references = [
        SecretRef::parse("secret://fixture/token").unwrap(),
        SecretRef::parse("secret://fixture/region").unwrap(),
    ];
    for allowed in [true, false] {
        let name = if allowed {
            "agent-a-config.json"
        } else {
            "agent-b-config.json"
        };
        let bootstrap =
            Arc::new(OpenBaoBootstrap::load(&root.join("provider").join(name)).unwrap());
        assert_eq!(bootstrap.settings().origin(), "https://localhost:38200");
        let mut operation = OpenBaoPreparation::new(bootstrap);
        let clock = Clock::new();
        let result = prepare_started_secret_task(
            SecretPreparationRequest {
                admission: ExecutionAdmission::New,
                mode: SecretPreparationMode::Execute,
                references: &references,
                task_remaining_ms: 60_000,
            },
            &mut operation,
            &clock,
            |values| {
                Ok(Zeroizing::new(
                    references
                        .iter()
                        .map(|r| values[r].expose_secret_for_rendering().to_owned())
                        .collect::<Vec<_>>(),
                ))
            },
        );
        if allowed {
            let SecretPreparationOutcome::Ready(ready) = result.unwrap() else {
                panic!("expected real KV preparation");
            };
            let values = ready.into_for_apply(clock.observe()).unwrap();
            assert!(
                values[0].as_str() == expected.expected_token.as_str(),
                "resolved token differed from owned fixture"
            );
            assert!(
                values[1] == "north",
                "resolved field differed from owned fixture"
            );
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.failure, Failure::Denied);
            assert_eq!(error.cleanup, SecretCleanupStatus::Confirmed);
        }
        assert!(operation.token.is_none());
        assert!(operation.snapshots.is_empty());
    }
}

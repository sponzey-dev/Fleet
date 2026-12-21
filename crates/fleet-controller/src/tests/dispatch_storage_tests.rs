//! Approval remains a valid durable decision while first delivery is deferred.

use super::*;
use fleet_application::storage_admission::{NewWorkStorageCheck, StorageAdmissionError};
use fleet_domain::storage_pressure::CapacityBlockReason;

fn profile_message(agent_id: &str, body: &str) -> fleet_protocol::WireMessage {
    fleet_protocol::WireMessage::new(
        "profile-fixture",
        "profile-fixture",
        Some(agent_id.into()),
        1,
        fleet_protocol::WirePayload::MetricsSnapshot {
            agent_id: agent_id.into(),
            body: body.into(),
        },
    )
}

const SUPPORTED_PROFILE: &str = r#"{"fleet_storage":{"profile":"fleet_storage_v1"}}"#;

#[test]
fn storage_profile_requires_current_authenticated_declaration_and_resets_on_replacement() {
    let mut registry = AgentSessionRegistry::default();
    let (handle, mut old_receiver) =
        session_handle("agent-1", "old", SystemTime::now(), vec![], Some(8));
    registry.register(handle);
    assert!(!registry.supports_storage_guard("agent-1"));
    assert!(!registry.record_storage_profile(
        "agent-1",
        "absent",
        &profile_message("agent-1", SUPPORTED_PROFILE)
    ));
    assert!(registry.record_storage_profile(
        "agent-1",
        "old",
        &profile_message("agent-1", SUPPORTED_PROFILE)
    ));
    assert!(registry.supports_storage_guard("agent-1"));
    let old_handle = registry.get("agent-1").unwrap();
    let (new_handle, _new_receiver) =
        session_handle("agent-1", "new", SystemTime::now(), vec![], Some(8));
    registry.register(new_handle);
    assert!(!registry.supports_storage_guard("agent-1"));
    assert!(!registry.record_storage_profile(
        "agent-1",
        "old",
        &profile_message("agent-1", SUPPORTED_PROFILE)
    ));
    assert!(!registry.supports_storage_guard("agent-1"));
    assert!(matches!(
        old_receiver.try_recv().unwrap(),
        AgentSessionOutboundMessage::Close {
            reason: AgentSessionCloseReason::ReplacedByNewSession
        }
    ));
    assert!(registry.record_storage_profile(
        "agent-1",
        "new",
        &profile_message("agent-1", SUPPORTED_PROFILE)
    ));
    assert!(!registry.record_storage_profile("agent-1", "old", &profile_message("agent-1", "{}")));
    assert!(registry.supports_storage_guard("agent-1"));
    let heartbeat = fleet_protocol::WireMessage::new(
        "beat",
        "session",
        Some("agent-1".into()),
        2,
        fleet_protocol::WirePayload::Heartbeat {
            agent_id: "agent-1".into(),
            status: "online".into(),
        },
    );
    assert!(!registry.record_storage_profile("agent-1", "new", &heartbeat));
    assert!(registry.supports_storage_guard("agent-1"));
    // Even re-registering a previously supported handle cannot carry authority.
    registry.register(old_handle);
    assert!(!registry.supports_storage_guard("agent-1"));
}

#[test]
fn storage_profile_missing_invalid_or_misbound_metrics_clear_current_support() {
    let mut registry = AgentSessionRegistry::default();
    let (handle, _receiver) =
        session_handle("agent-1", "current", SystemTime::now(), vec![], Some(8));
    registry.register(handle);
    for body in [
        "{}",
        "null",
        "[]",
        "not json",
        r#"{"fleet_storage":null}"#,
        r#"{"fleet_storage":{}}"#,
        r#"{"fleet_storage":{"profile":"future"}}"#,
        r#"{"fleet_storage":{"profile":true}}"#,
        r#"{"fleet_storage":{"profile":"fleet_storage_v1","profile":"fleet_storage_v1"}}"#,
        r#"{"fleet_storage":{"profile":"fleet_storage_v1"},"fleet_storage":{"profile":"fleet_storage_v1"}}"#,
    ] {
        assert!(registry.record_storage_profile(
            "agent-1",
            "current",
            &profile_message("agent-1", SUPPORTED_PROFILE)
        ));
        assert!(
            !registry.record_storage_profile(
                "agent-1",
                "current",
                &profile_message("agent-1", body)
            ),
            "{body}"
        );
        assert!(!registry.supports_storage_guard("agent-1"), "{body}");
    }
    for header in [None, Some("agent-other".into())] {
        registry.record_storage_profile(
            "agent-1",
            "current",
            &profile_message("agent-1", SUPPORTED_PROFILE),
        );
        let mut message = profile_message("agent-1", SUPPORTED_PROFILE);
        message.agent_id = header;
        assert!(!registry.record_storage_profile("agent-1", "current", &message));
        assert!(!registry.supports_storage_guard("agent-1"));
    }
    registry.record_storage_profile(
        "agent-1",
        "current",
        &profile_message("agent-1", SUPPORTED_PROFILE),
    );
    assert!(!registry.record_storage_profile(
        "agent-1",
        "current",
        &profile_message("agent-other", SUPPORTED_PROFILE)
    ));
    assert!(!registry.supports_storage_guard("agent-1"));
    assert!(!registry.supports_storage_guard("agent-other"));
}

#[test]
fn storage_profile_final_enqueue_defers_replaced_peer_but_critical_control_still_passes() {
    use fleet_application::AssignmentDispatchSend;
    let mut registry = AgentSessionRegistry::default();
    let (handle, _receiver) = session_handle("agent-1", "old", SystemTime::now(), vec![], Some(8));
    registry.register(handle);
    registry.record_storage_profile(
        "agent-1",
        "old",
        &profile_message("agent-1", SUPPORTED_PROFILE),
    );
    assert!(registry.supports_storage_guard("agent-1"));
    let (new_handle, mut receiver) =
        session_handle("agent-1", "new", SystemTime::now(), vec![], Some(8));
    registry.register(new_handle);
    let message = task_assignment_wire_message("agent-1");
    assert_eq!(
        registry
            .try_send_new_task("agent-1", message.clone())
            .unwrap(),
        AssignmentDispatchSend::DeferredPeer
    );
    assert!(receiver.try_recv().is_err());
    let cancel = fleet_protocol::WireMessage::new(
        "cancel",
        "task",
        Some("agent-1".into()),
        2,
        fleet_protocol::WirePayload::TaskCancel {
            job_id: "job".into(),
            task_id: "task".into(),
            reason: "fixture".into(),
        },
    );
    registry.try_send("agent-1", cancel.clone()).unwrap();
    assert!(
        matches!(receiver.try_recv().unwrap(), AgentSessionOutboundMessage::Wire(wire) if *wire == cancel)
    );
    assert!(registry.record_storage_profile(
        "agent-1",
        "new",
        &profile_message("agent-1", SUPPORTED_PROFILE)
    ));
    assert_eq!(
        registry.try_send_new_task("agent-1", message).unwrap(),
        AssignmentDispatchSend::Sent
    );
    assert!(receiver.try_recv().is_ok());
    assert!(receiver.try_recv().is_err());
}

struct LowSpace;
impl NewWorkStorageCheck for LowSpace {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        Err(StorageAdmissionError::new(CapacityBlockReason::LowSpace))
    }
}

#[test]
fn approval_commits_under_storage_pressure_and_same_assignment_dispatches_once_after_recovery() {
    let store = SqliteStore::in_memory().unwrap();
    store
        .insert_admin_token_hash(&hash_token("admin-token"))
        .unwrap();
    save_test_agent(&store, "agent-1");
    let create = route_request(
        &high_risk_command_job_request("job-deferred", "agent-1", "bash"),
        &store,
    )
    .unwrap();
    assert!(create.starts_with("HTTP/1.1 201"));
    assert!(create.contains("pending_approval"));
    let approval = store
        .find_pending_approval_for_job("job-deferred")
        .unwrap()
        .unwrap();
    let request = admin_json_post(
        &format!("/api/approvals/{}/approve", approval.id),
        "{\"reason\":\"fixture approval\"}",
    );
    let (handle, mut receiver) = session_handle(
        "agent-1",
        "conn-deferred",
        SystemTime::now(),
        vec!["persistent_session".into()],
        Some(64),
    );
    let sessions = Arc::new(Mutex::new(AgentSessionRegistry::default()));
    register_storage_guard_session(&mut sessions.lock().unwrap(), handle);
    let response = route_request_with_storage(
        &request,
        &store,
        None,
        &ControllerIdentity::dev_insecure(),
        &ControllerRuntimeMetadata::default(),
        Some(&sessions),
        &LowSpace,
    )
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("\"status\":\"approved\""));
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        store
            .find_job_status_value("job-deferred")
            .unwrap()
            .as_deref(),
        Some("queued")
    );
    let pending = store
        .list_pending_dispatch_assignments(None, None, 10)
        .unwrap();
    assert_eq!(pending.len(), 1);
    let original = pending[0].envelope.clone();
    let output = dispatch_pending_assignments(
        &store,
        &sessions,
        None,
        Some(JobId::new("job-deferred").unwrap()),
        10,
        &TestAllowStorage,
    )
    .unwrap();
    assert_eq!(output.dispatched_count, 1);
    let sent = receiver.try_recv().unwrap();
    assert!(
        matches!(sent,AgentSessionOutboundMessage::Wire(message) if matches!(message.payload,fleet_protocol::WirePayload::TaskAssignment{..}))
    );
    assert!(receiver.try_recv().is_err());
    assert!(
        store
            .list_pending_dispatch_assignments(None, None, 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(original.target_agent_id.as_str(), "agent-1");
    assert_eq!(
        store
            .list_audit_events(100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "approval_approved")
            .count(),
        1
    );
}

#[test]
fn dispatch_probe_scope_includes_grant_without_turning_it_into_new_job_admission() {
    for suffix in ["", "?fixture=true"] {
        let request = format!("POST /api/approvals/item/approve{suffix} HTTP/1.1\r\n\r\n");
        assert!(!requires_new_job_storage_probe(&request));
        assert!(requires_dispatch_storage_probe(&request));
    }
    for request in [
        "GET /api/approvals/item/approve HTTP/1.1",
        "POST /api/approvals/item/reject HTTP/1.1",
        "POST /api/approvals/expire HTTP/1.1",
        "POST /api/jobs/item/cancel HTTP/1.1",
    ] {
        assert!(!requires_dispatch_storage_probe(request));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_profile_live_websocket_resumes_own_assignment_behind_unsupported_backlog() {
    use super::scheduled_drift_storage_tests::{observer, wait_for};
    let root = tempfile::tempdir().unwrap();
    let sqlite = SqliteStore::in_memory().unwrap();
    sqlite
        .insert_admin_token_hash(&hash_token("admin-token"))
        .unwrap();
    save_test_agent(&sqlite, "agent-old");
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    sqlite
        .save_agent(agent_fixture(
            "agent-ready",
            "agent-ready",
            &keys.public_key_hex,
            &keys.fingerprint,
        ))
        .unwrap();
    for i in 0..100 {
        let response = route_request(
            &command_job_request(&format!("backlog-{i:03}"), "agent-old", true),
            &sqlite,
        )
        .unwrap();
        assert!(response.starts_with("HTTP/1.1 201"));
    }
    let response = route_request(
        &command_job_request("ready-last", "agent-ready", true),
        &sqlite,
    )
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 201"));
    let first_page = sqlite
        .list_pending_dispatch_assignments(None, None, 100)
        .unwrap();
    assert_eq!(first_page.len(), 100);
    assert!(
        first_page
            .iter()
            .all(|a| a.envelope.target_agent_id.as_str() == "agent-old")
    );
    let original = sqlite
        .list_pending_dispatch_assignments(Some(&AgentId::new("agent-ready").unwrap()), None, 1)
        .unwrap()
        .remove(0)
        .envelope;
    // A persisted previous session's support is deliberately present.
    sqlite
        .insert_metrics_snapshot("agent-ready", SUPPORTED_PROFILE, UNIX_EPOCH)
        .unwrap();
    let store = Arc::new(Mutex::new(ControllerStore::Sqlite(sqlite)));
    let sessions = Arc::new(Mutex::new(AgentSessionRegistry::default()));
    let (old, _old_receiver) =
        session_handle("agent-old", "old-peer", SystemTime::now(), vec![], Some(8));
    sessions.lock().unwrap().register(old);
    let (owner, context, _, _) = observer(80);
    let state = ControllerAppState {
        storage: Some(context),
        store: store.clone(),
        artifact_store: Arc::new(Mutex::new(
            LocalArtifactStore::new(root.path().join("artifacts")).unwrap(),
        )),
        identity: Arc::new(ControllerIdentity::dev_insecure()),
        metadata: Arc::new(ControllerRuntimeMetadata::default()),
        sessions: sessions.clone(),
        catalog_sync_submitter: None,
        verification_recovery: None,
        admin_auth: None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/api/agents/ws", get(axum_agent_websocket))
        .with_state(state);
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_receiver.await;
            })
            .await
            .unwrap();
    });
    let (continue_sender, continue_receiver) = std::sync::mpsc::channel();
    let client = tokio::task::spawn_blocking(move || {
        use tungstenite::{Message, WebSocket};
        fn send(socket: &mut WebSocket<std::net::TcpStream>, message: fleet_protocol::WireMessage) {
            socket
                .send(Message::Text(
                    fleet_protocol::encode_message(&message).unwrap(),
                ))
                .unwrap();
        }
        fn read(socket: &mut WebSocket<std::net::TcpStream>) -> fleet_protocol::WireMessage {
            loop {
                match socket.read().unwrap() {
                    Message::Text(text) => return fleet_protocol::decode_message(&text).unwrap(),
                    Message::Ping(bytes) => socket.send(Message::Pong(bytes)).unwrap(),
                    other => panic!("unexpected fixture frame: {other:?}"),
                }
            }
        }
        let stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (mut socket, _) =
            tungstenite::client(format!("ws://{address}/api/agents/ws"), stream).unwrap();
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "hello",
                "session",
                Some("agent-ready".into()),
                1,
                fleet_protocol::WirePayload::AgentHello {
                    agent_id: "agent-ready".into(),
                    fingerprint: keys.fingerprint,
                },
            ),
        );
        let fleet_protocol::WirePayload::AuthChallenge { nonce } = read(&mut socket).payload else {
            panic!("expected challenge");
        };
        let signature = fleet_core::sign_challenge(&keys.private_key_hex, &nonce).unwrap();
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "auth",
                "session",
                Some("agent-ready".into()),
                1,
                fleet_protocol::WirePayload::AuthResponse { nonce, signature },
            ),
        );
        assert!(matches!(
            read(&mut socket).payload,
            fleet_protocol::WirePayload::AuthAccepted { .. }
        ));
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "heartbeat",
                "session",
                Some("agent-ready".into()),
                1,
                fleet_protocol::WirePayload::Heartbeat {
                    agent_id: "agent-ready".into(),
                    status: "online".into(),
                },
            ),
        );
        send(&mut socket, profile_message("agent-ready", "{}"));
        continue_receiver
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        send(
            &mut socket,
            profile_message("agent-ready", SUPPORTED_PROFILE),
        );
        let received = read(&mut socket);
        let _ = socket.close(None);
        received
    });
    wait_for(|| {
        sqlite_test_store(&store.lock().unwrap())
            .latest_metrics_snapshot("agent-ready")
            .unwrap()
            .is_some_and(|snapshot| snapshot.body == "{}")
    })
    .await;
    assert!(
        !sessions
            .lock()
            .unwrap()
            .supports_storage_guard("agent-ready")
    );
    assert_eq!(
        sqlite_test_store(&store.lock().unwrap())
            .find_task_assignment_status(original.task_id.as_str())
            .unwrap()
            .as_deref(),
        Some("queued")
    );
    continue_sender.send(()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(8), client)
        .await
        .unwrap()
        .unwrap();
    let fleet_protocol::WirePayload::TaskAssignment { envelope, .. } = received.payload else {
        panic!("expected first task after declaration");
    };
    assert_eq!(envelope, task_envelope_to_wire(&original));
    {
        let store = store.lock().unwrap();
        let sqlite = sqlite_test_store(&store);
        assert_eq!(
            sqlite
                .find_task_assignment_status(original.task_id.as_str())
                .unwrap()
                .as_deref(),
            Some("dispatched")
        );
        assert_eq!(
            sqlite
                .list_pending_dispatch_assignments(None, None, 100)
                .unwrap()
                .len(),
            100
        );
        assert_eq!(
            sqlite
                .list_audit_events_by_category(AuditCategory::Job, 1000)
                .unwrap()
                .iter()
                .filter(|a| a.action == "task_dispatched")
                .count(),
            1
        );
    }
    let _ = shutdown_sender.send(());
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    drop(owner);
}

struct CriticalBlockedSource;
impl fleet_application::storage_observation::StorageCapacityPort for CriticalBlockedSource {
    fn observe_capacity(
        &self,
    ) -> fleet_application::storage_observation::StorageCapacityObservation {
        use fleet_application::storage_observation::*;
        let now = SystemTime::now();
        StorageCapacityObservation {
            observed_at: now,
            elapsed: Duration::ZERO,
            volumes: vec![StorageVolumeCapacity {
                volume_id: 1,
                capacity: fleet_domain::storage_pressure::CapacitySample::new(1024, 0, now)
                    .unwrap(),
            }],
            locations: [
                StorageLocation::ControllerDatabase,
                StorageLocation::ControllerArtifacts,
            ]
            .into_iter()
            .map(|location| StorageLocationCapacity {
                location,
                volume: Ok(1),
            })
            .collect(),
        }
    }
}
impl fleet_application::storage_observation::StorageUsagePort for CriticalBlockedSource {
    fn observe_usage(&self) -> fleet_application::storage_observation::StorageUsageObservation {
        fleet_application::storage_observation::StorageUsageObservation {
            observed_at: SystemTime::now(),
            elapsed: Duration::ZERO,
            components: vec![],
        }
    }
}

pub(super) fn blocked_critical_context() -> (
    fleet_store::storage_monitor::StorageMonitor,
    Arc<storage_runtime::ControllerStorageContext>,
) {
    let monitor =
        fleet_store::storage_monitor::StorageMonitor::spawn(CriticalBlockedSource).unwrap();
    let context = Arc::new(storage_runtime::ControllerStorageContext {
        settings: Default::default(),
        client: monitor.client(),
    });
    (monitor, context)
}

#[test]
fn cancellation_under_each_storage_refusal_never_calls_the_new_work_guard() {
    struct Refusal(AtomicUsize, CapacityBlockReason);
    impl NewWorkStorageCheck for Refusal {
        fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(StorageAdmissionError::new(self.1))
        }
    }
    for reason in [
        CapacityBlockReason::LowSpace,
        CapacityBlockReason::Unavailable,
        CapacityBlockReason::Stale,
    ] {
        let store = SqliteStore::in_memory().unwrap();
        store
            .insert_admin_token_hash(&hash_token("critical-fixture"))
            .unwrap();
        save_test_agent(&store, "agent-critical");
        save_test_job(&store, "job-critical");
        save_test_assignment(&store, "job-critical", "task-critical", "agent-critical");
        store
            .update_task_assignment_status(
                "task-critical",
                AssignmentStatus::Started,
                SystemTime::now(),
                None,
            )
            .unwrap();
        let sessions = Arc::new(Mutex::new(AgentSessionRegistry::default()));
        let (handle, mut receiver) = session_handle(
            "agent-critical",
            "critical-session",
            SystemTime::now(),
            vec![],
            Some(8),
        );
        sessions.lock().unwrap().register(handle);
        let guard = Refusal(AtomicUsize::new(0), reason);
        let response = route_request_with_storage(
            "POST /api/jobs/job-critical/cancel HTTP/1.1\r\nAuthorization: Bearer critical-fixture\r\nContent-Length: 0\r\n\r\n",
            &store, None, &ControllerIdentity::dev_insecure(), &ControllerRuntimeMetadata::default(), Some(&sessions), &guard,
        ).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert_eq!(guard.0.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .find_task_assignment_status("task-critical")
                .unwrap()
                .as_deref(),
            Some("canceled")
        );
        assert!(
            matches!(receiver.try_recv().unwrap(), AgentSessionOutboundMessage::Wire(message) if matches!(message.payload, fleet_protocol::WirePayload::TaskCancel { .. }))
        );
    }
}

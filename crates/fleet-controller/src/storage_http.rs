//! Protected, cache-only storage diagnostics. Filesystem probes and canonical
//! state writes are owned elsewhere; HTTP exposes no private path/device IDs.

use fleet_application::storage_observation::{STORAGE_SAMPLE_INTERVAL, StorageObservationError};
use fleet_application::storage_status::*;
use fleet_domain::storage_pressure::{GrowthUnknownReason, ObservationCompleteness, StorageGrowth};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

pub(super) fn is_read_request(request: &str) -> bool {
    let mut parts = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    parts.next() == Some("GET")
        && parts
            .next()
            .is_some_and(|path| crate::path_without_query(path) == "/api/storage")
}

pub(super) fn handle(request: &str, state: &crate::ControllerAppState) -> String {
    // Release the canonical store before reading the observer cache. The read
    // does not submit a fresh probe or start another journal/database owner.
    let context = match state.store.lock() {
        Ok(store) => {
            crate::authenticate_admin_request_with_metadata(request, &*store, &state.metadata)
        }
        Err(_) => {
            return crate::no_store(crate::response(
                503,
                "application/json",
                "{\"error\":\"storage_status_unavailable\"}\n",
            ));
        }
    };
    match context {
        Ok(Some(context)) if context.allows(crate::AdminPermission::AgentRead) => {
            read_response(state.storage.as_deref())
        }
        Ok(Some(_)) => {
            crate::no_store(crate::forbidden_response(crate::AdminPermission::AgentRead))
        }
        Ok(None) => crate::no_store(crate::response(
            401,
            "application/json",
            "{\"error\":\"unauthorized\"}\n",
        )),
        Err(_) => crate::no_store(crate::response(
            503,
            "application/json",
            "{\"error\":\"storage_status_unavailable\"}\n",
        )),
    }
}

fn state(value: StorageDiagnosticState) -> &'static str {
    match value {
        StorageDiagnosticState::Normal => "normal",
        StorageDiagnosticState::Warning => "warning",
        StorageDiagnosticState::Blocked => "blocked",
        StorageDiagnosticState::Unknown => "unknown",
        StorageDiagnosticState::Stale => "stale",
    }
}
fn reason(value: StorageDiagnosticReason) -> &'static str {
    match value {
        StorageDiagnosticReason::LowSpace => "low_space",
        StorageDiagnosticReason::Unavailable => "unavailable",
        StorageDiagnosticReason::Stale => "stale",
        StorageDiagnosticReason::InvalidTime => "invalid_time",
        StorageDiagnosticReason::InvalidObservation => "invalid_observation",
    }
}
fn issue(value: StorageObservationError) -> &'static str {
    match value {
        StorageObservationError::Unavailable => "unavailable",
        StorageObservationError::PermissionDenied => "permission_denied",
        StorageObservationError::MissingPath => "missing_path",
        StorageObservationError::UnsafePath => "unsafe_path",
        StorageObservationError::Unsupported => "unsupported",
        StorageObservationError::InvalidCapacity => "invalid_capacity",
        StorageObservationError::TimedOut => "timed_out",
        StorageObservationError::BudgetExceeded => "budget_exceeded",
        StorageObservationError::ChangedDuringProbe => "changed_during_probe",
    }
}
fn quality(value: ObservationCompleteness) -> &'static str {
    match value {
        ObservationCompleteness::Complete => "complete",
        ObservationCompleteness::Partial => "partial",
    }
}
fn millis(value: Duration) -> Option<String> {
    u64::try_from(value.as_millis()).ok().map(|v| v.to_string())
}
fn timestamp(value: SystemTime) -> Option<String> {
    value
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(millis)
}
fn growth(value: StorageGrowth) -> Value {
    if let StorageGrowth::Measured {
        delta_bytes,
        elapsed,
    } = value
        && delta_bytes.unsigned_abs() <= u128::from(u64::MAX)
        && elapsed.as_millis() > 0
        && let Some(elapsed_ms) = millis(elapsed)
    {
        return json!({"state":"measured","reason":null,"delta_bytes":delta_bytes.to_string(),"elapsed_ms":elapsed_ms});
    }
    let reason = match value {
        StorageGrowth::Unknown(GrowthUnknownReason::FirstSample) => "first_sample",
        StorageGrowth::Unknown(GrowthUnknownReason::SeriesChanged) => "series_changed",
        StorageGrowth::Unknown(GrowthUnknownReason::Incomplete) => "incomplete",
        _ => "invalid_time",
    };
    json!({"state":"unknown","reason":reason,"delta_bytes":null,"elapsed_ms":null})
}

/// Explicit HTTP DTO projection; domain/store types are never serialized.
pub(super) fn diagnostic_json(status: &StorageStatus) -> Value {
    json!({
        "profile":fleet_protocol::FLEET_STORAGE_PROFILE,
        "scope":match status.scope {StorageStatusScope::Controller=>"controller",StorageStatusScope::Agent=>"agent"},
        "sequence":status.sequence.map(|v|v.to_string()),"state":state(status.state),"reason":status.reason.map(reason),
        "completeness":quality(status.completeness),
        "capacity_observed_at_ms":status.capacity_at.and_then(timestamp),"usage_observed_at_ms":status.usage_at.and_then(timestamp),
        "capacity_elapsed_ms":status.capacity_elapsed.and_then(millis),"usage_elapsed_ms":status.usage_elapsed.and_then(millis),
        "usage_freshness":match status.usage_freshness {StorageFreshness::Fresh=>"fresh",StorageFreshness::Stale=>"stale",StorageFreshness::Unknown=>"unknown",StorageFreshness::InvalidTime=>"invalid_time"},
        "policy":status.settings.map(|settings|json!({"block_bytes":settings.admission_policy().block_bytes().to_string(),"warn_bytes":settings.admission_policy().warn_bytes().to_string(),"sample_interval_ms":millis(STORAGE_SAMPLE_INTERVAL),"display_max_age_ms":millis(settings.display_policy().max_age()),"admission_max_age_ms":millis(settings.admission_policy().max_age())})),
        "volumes":status.volumes.iter().map(|v|json!({"id":format!("volume-{}",v.id),"total_bytes":v.sample.total_bytes().to_string(),"available_bytes":v.sample.available_bytes().to_string(),"observed_at_ms":timestamp(v.sample.observed_at()),"state":state(v.state),"reason":v.reason.map(reason)})).collect::<Vec<_>>(),
        "locations":status.locations.iter().map(|v|json!({"id":v.location.as_str(),"volume_id":v.volume.map(|id|format!("volume-{id}")),"issue":v.issue.map(issue)})).collect::<Vec<_>>(),
        "components":status.components.iter().map(|v|json!({"id":v.component.as_str(),"present":v.present,"logical_bytes":v.logical_bytes.map(|n|n.to_string()),"allocated_bytes":v.allocated_bytes.map(|n|n.to_string()),"completeness":quality(v.completeness),"entries_observed":v.entries_observed.map(|n|n.to_string()),"issue":v.issue.map(issue),"logical_growth":growth(v.logical_growth),"allocated_growth":growth(v.allocated_growth)})).collect::<Vec<_>>(),
        "logical_journal":status.logical_journal.as_ref().map(|v|json!({"observed_at_ms":timestamp(v.observed_at),"used_reports":v.usage.as_ref().ok().map(|n|n.reports.to_string()),"used_bytes":v.usage.as_ref().ok().map(|n|n.bytes.to_string()),"limit_reports":v.limit.reports.to_string(),"limit_bytes":v.limit.bytes.to_string(),"final_reserve_reports":v.final_reserve.reports.to_string(),"final_reserve_bytes":v.final_reserve.bytes.to_string(),"issue":v.usage.as_ref().err().copied().map(issue)})),
    })
}

pub(super) fn read_response(
    context: Option<&crate::storage_runtime::ControllerStorageContext>,
) -> String {
    let snapshot = context.and_then(|v| v.client.latest().ok().flatten());
    let status = ReadStorageStatus::execute(
        StorageStatusScope::Controller,
        snapshot.as_deref(),
        context.map(|v| v.settings),
        SystemTime::now(),
    );
    crate::no_store(crate::response(
        200,
        "application/json",
        &format!("{}\n", diagnostic_json(&status)),
    ))
}

#[cfg(test)]
mod tests {
    use crate::*;
    use fleet_application::storage_observation::*;
    use fleet_application::storage_status::*;
    use fleet_domain::storage_pressure::StorageGrowth;

    #[test]
    fn storage_read_requires_auth_and_existing_agent_read_roles_and_never_caches_unknown() {
        let store = SqliteStore::in_memory().unwrap();
        for credential in ["", "Authorization: Bearer invalid\r\n"] {
            let response = route_request(
                &format!("GET /api/storage HTTP/1.1\r\n{credential}\r\n"),
                &store,
            )
            .unwrap();
            assert!(response.starts_with("HTTP/1.1 401"));
            assert!(response.contains("Cache-Control: no-store"));
        }
        for role in ["owner", "admin", "operator", "viewer"] {
            let store = SqliteStore::in_memory().unwrap();
            store
                .insert_admin_token_hash_with_identity(&hash_token(role), role, role)
                .unwrap();
            let response=route_request(&format!("GET /api/storage?path=/must/not/read HTTP/1.1\r\nAuthorization: Bearer {role}\r\n\r\n"),&store).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{role}: {response}");
            assert!(response.contains("Cache-Control: no-store"));
            let body: serde_json::Value =
                serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["state"], "unknown");
            assert_eq!(
                body["components"][0]["logical_bytes"],
                serde_json::Value::Null
            );
            assert!(body["policy"].is_null());
            assert!(!response.contains("must/not/read"));
        }
        assert_eq!(
            required_permission_for_route("GET", "/api/storage"),
            Some(AdminPermission::AgentRead)
        );
    }

    #[test]
    fn storage_browser_modules_are_embedded_public_javascript_not_html_fallback() {
        let store = SqliteStore::in_memory().unwrap();
        for (path, marker) in [
            ("storage-view.js", "parseStorageDiagnostic"),
            ("storage-panel.js", "renderStoragePanel"),
            ("storage-reader.js", "createStorageReader"),
        ] {
            let response =
                route_request(&format!("GET /admin/{path} HTTP/1.1\r\n\r\n"), &store).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{path}");
            assert!(response.contains("application/javascript"));
            assert!(response.contains(marker));
            assert!(!response.contains("<html"));
        }
    }

    #[test]
    fn storage_http_numbers_and_growth_are_exact_decimal_strings() {
        let mut status = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            None,
            Some(fleet_application::storage_observation::StorageProtectionSettings::default()),
            SystemTime::now(),
        );
        status.sequence = Some(u64::MAX);
        status.components[0].logical_bytes = Some(u64::MAX);
        status.components[0].logical_growth = StorageGrowth::Measured {
            delta_bytes: -i128::from(u64::MAX),
            elapsed: Duration::from_secs(15),
        };
        let body = super::diagnostic_json(&status);
        assert_eq!(body["sequence"], u64::MAX.to_string());
        assert_eq!(body["components"][0]["logical_bytes"], u64::MAX.to_string());
        assert_eq!(
            body["components"][0]["logical_growth"]["delta_bytes"],
            format!("-{}", u64::MAX)
        );
        assert_eq!(
            body["components"][0]["logical_growth"]["elapsed_ms"],
            "15000"
        );
        assert_eq!(body["policy"]["display_max_age_ms"], "45000");
        assert_eq!(body["policy"]["admission_max_age_ms"], "1000");
        assert_eq!(body["profile"], fleet_protocol::FLEET_STORAGE_PROFILE);
        assert!(body.to_string().len() < 16_384);
    }

    struct CountingSource(Arc<std::sync::atomic::AtomicUsize>);
    impl StorageCapacityPort for CountingSource {
        fn observe_capacity(&self) -> StorageCapacityObservation {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let now = SystemTime::now();
            StorageCapacityObservation {
                observed_at: now,
                elapsed: Duration::ZERO,
                volumes: vec![StorageVolumeCapacity {
                    volume_id: 987654321,
                    capacity: fleet_domain::storage_pressure::CapacitySample::new(
                        u64::MAX,
                        u64::MAX - 1,
                        now,
                    )
                    .unwrap(),
                }],
                locations: [
                    StorageLocation::ControllerDatabase,
                    StorageLocation::ControllerArtifacts,
                ]
                .into_iter()
                .map(|location| StorageLocationCapacity {
                    location,
                    volume: Ok(987654321),
                })
                .collect(),
            }
        }
    }
    impl StorageUsagePort for CountingSource {
        fn observe_usage(&self) -> StorageUsageObservation {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            StorageUsageObservation {
                observed_at: SystemTime::now(),
                elapsed: Duration::ZERO,
                components: vec![],
            }
        }
    }

    #[test]
    fn authenticated_storage_handler_reads_only_the_bounded_cache_and_never_raw_device_identity() {
        use std::sync::atomic::Ordering;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let monitor =
            fleet_store::storage_monitor::StorageMonitor::spawn(CountingSource(calls.clone()))
                .unwrap();
        let context = Arc::new(crate::storage_runtime::ControllerStorageContext {
            settings: StorageProtectionSettings::default(),
            client: monitor.client(),
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while context.client.latest().unwrap().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(context.client.latest().unwrap().is_some());
        let store = SqliteStore::in_memory().unwrap();
        store
            .insert_admin_token_hash(&hash_token("storage-read-fixture"))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let state = ControllerAppState {
            storage: Some(context),
            store: Arc::new(Mutex::new(ControllerStore::Sqlite(store))),
            artifact_store: Arc::new(Mutex::new(
                LocalArtifactStore::new(root.path().join("artifacts")).unwrap(),
            )),
            identity: Arc::new(ControllerIdentity::dev_insecure()),
            metadata: Arc::new(ControllerRuntimeMetadata::default()),
            sessions: Arc::new(Mutex::new(AgentSessionRegistry::default())),
            catalog_sync_submitter: None,
            verification_recovery: None,
            admin_auth: None,
        };
        let before = calls.load(Ordering::SeqCst);
        for _ in 0..3 {
            let response = super::handle(
                "GET /api/storage HTTP/1.1\r\nAuthorization: Bearer storage-read-fixture\r\n\r\n",
                &state,
            );
            assert!(response.starts_with("HTTP/1.1 200"));
            let body: serde_json::Value =
                serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["state"], "normal");
            assert_eq!(body["completeness"], "partial");
            assert_eq!(body["volumes"][0]["id"], "volume-1");
            assert_eq!(
                body["volumes"][0]["available_bytes"],
                (u64::MAX - 1).to_string()
            );
            assert!(!response.contains("987654321"));
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            before,
            "diagnostic GET must not probe or refresh"
        );
        monitor.shutdown().unwrap();
    }
}

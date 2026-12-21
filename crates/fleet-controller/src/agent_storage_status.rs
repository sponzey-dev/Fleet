//! Read-time Agent storage diagnostics. Only the latest HTTP namespace is
//! projected; persisted telemetry and historical pages remain unchanged.

use fleet_application::storage_observation::*;
use fleet_application::storage_status::*;
use fleet_domain::storage_pressure::{
    CapacitySample, GrowthUnknownReason, ObservationCompleteness, StorageGrowth,
};
use fleet_protocol::storage as wire;
use std::time::{Duration, SystemTime};

fn timestamp(value: wire::DecimalU64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(value.value()))
}
fn quality(value: wire::QualityWire) -> ObservationCompleteness {
    match value {
        wire::QualityWire::Complete => ObservationCompleteness::Complete,
        wire::QualityWire::Partial => ObservationCompleteness::Partial,
    }
}
fn state(value: wire::StateWire) -> StorageDiagnosticState {
    match value {
        wire::StateWire::Normal => StorageDiagnosticState::Normal,
        wire::StateWire::Warning => StorageDiagnosticState::Warning,
        wire::StateWire::Blocked => StorageDiagnosticState::Blocked,
        wire::StateWire::Unknown => StorageDiagnosticState::Unknown,
        wire::StateWire::Stale => StorageDiagnosticState::Stale,
    }
}
fn reason(value: wire::ReasonWire) -> StorageDiagnosticReason {
    match value {
        wire::ReasonWire::LowSpace => StorageDiagnosticReason::LowSpace,
        wire::ReasonWire::Unavailable => StorageDiagnosticReason::Unavailable,
        wire::ReasonWire::Stale => StorageDiagnosticReason::Stale,
        wire::ReasonWire::InvalidTime => StorageDiagnosticReason::InvalidTime,
        wire::ReasonWire::InvalidObservation => StorageDiagnosticReason::InvalidObservation,
    }
}
fn issue(value: wire::IssueWire) -> StorageObservationError {
    match value {
        wire::IssueWire::Unavailable => StorageObservationError::Unavailable,
        wire::IssueWire::PermissionDenied => StorageObservationError::PermissionDenied,
        wire::IssueWire::MissingPath => StorageObservationError::MissingPath,
        wire::IssueWire::UnsafePath => StorageObservationError::UnsafePath,
        wire::IssueWire::Unsupported => StorageObservationError::Unsupported,
        wire::IssueWire::InvalidCapacity => StorageObservationError::InvalidCapacity,
        wire::IssueWire::TimedOut => StorageObservationError::TimedOut,
        wire::IssueWire::BudgetExceeded => StorageObservationError::BudgetExceeded,
        wire::IssueWire::ChangedDuringProbe => StorageObservationError::ChangedDuringProbe,
    }
}
fn growth(value: &wire::GrowthWire) -> StorageGrowth {
    match (value.delta_bytes, value.elapsed_ms, value.reason) {
        (Some(delta), Some(elapsed), None) => StorageGrowth::Measured {
            delta_bytes: delta.value(),
            elapsed: Duration::from_millis(elapsed.value()),
        },
        (_, _, Some(reason)) => StorageGrowth::Unknown(match reason {
            wire::GrowthReasonWire::FirstSample => GrowthUnknownReason::FirstSample,
            wire::GrowthReasonWire::SeriesChanged => GrowthUnknownReason::SeriesChanged,
            wire::GrowthReasonWire::Incomplete => GrowthUnknownReason::Incomplete,
            wire::GrowthReasonWire::InvalidTime => GrowthUnknownReason::InvalidTime,
        }),
        _ => StorageGrowth::Unknown(GrowthUnknownReason::Incomplete),
    }
}
fn rank(value: StorageDiagnosticState) -> u8 {
    match value {
        StorageDiagnosticState::Normal => 0,
        StorageDiagnosticState::Warning => 1,
        StorageDiagnosticState::Blocked => 2,
        StorageDiagnosticState::Stale => 3,
        StorageDiagnosticState::Unknown => 4,
    }
}
fn preserve_restriction(
    current: &mut StorageDiagnosticState,
    current_reason: &mut Option<StorageDiagnosticReason>,
    old: wire::StateWire,
    old_reason: Option<wire::ReasonWire>,
) {
    if rank(state(old)) > rank(*current) {
        *current = state(old);
        *current_reason = old_reason.map(reason);
    }
}

fn project(value: &wire::StorageMetadataWire, now: SystemTime) -> Result<StorageStatus, ()> {
    let settings = StorageProtectionSettings::new(
        value.policy.block_bytes.value(),
        value.policy.warn_bytes.value(),
    )
    .map_err(|_| ())?;
    let (Some(sequence), Some(capacity_at), Some(usage_at)) = (
        value.sequence,
        value.capacity_observed_at_ms,
        value.usage_observed_at_ms,
    ) else {
        if value.sequence.is_some()
            || value.capacity_observed_at_ms.is_some()
            || value.usage_observed_at_ms.is_some()
            || !value.volumes.is_empty()
            || value.state != wire::StateWire::Unknown
        {
            return Err(());
        }
        return Ok(ReadStorageStatus::execute(
            StorageStatusScope::Agent,
            None,
            Some(settings),
            now,
        ));
    };
    let capacity_at = timestamp(capacity_at).ok_or(())?;
    let usage_at = timestamp(usage_at).ok_or(())?;
    let mut volumes = Vec::with_capacity(value.volumes.len());
    for (index, volume) in value.volumes.iter().enumerate() {
        let at = volume.observed_at_ms.and_then(timestamp).ok_or(())?;
        volumes.push(StorageVolumeCapacity {
            volume_id: index as u64 + 1,
            capacity: CapacitySample::new(
                volume.total_bytes.value(),
                volume.available_bytes.value(),
                at,
            )
            .map_err(|_| ())?,
        });
    }
    let locations = value
        .locations
        .iter()
        .map(|location| StorageLocationCapacity {
            location: if location.id == "agent_journal" {
                StorageLocation::AgentJournal
            } else {
                StorageLocation::AgentNonce
            },
            volume: match &location.volume_id {
                Some(id) => value
                    .volumes
                    .iter()
                    .position(|v| &v.id == id)
                    .map(|index| index as u64 + 1)
                    .ok_or(StorageObservationError::Unavailable),
                None => Err(location
                    .issue
                    .map(issue)
                    .unwrap_or(StorageObservationError::Unavailable)),
            },
        })
        .collect();
    let mut components = Vec::with_capacity(value.components.len());
    let mut component_growth = Vec::with_capacity(value.components.len());
    for item in &value.components {
        let component = match item.id.as_str() {
            "agent_journal" => StorageComponent::AgentJournal,
            "agent_rollback_journal" => StorageComponent::AgentRollbackJournal,
            _ => StorageComponent::AgentNonce,
        };
        let measurement = match item.present {
            None => Err(item
                .issue
                .map(issue)
                .unwrap_or(StorageObservationError::Unavailable)),
            Some(present) => Ok(StorageUsageMeasurement {
                present,
                logical_bytes: item.logical_bytes.map(|v| v.value()),
                allocated_bytes: item.allocated_bytes.map(|v| v.value()),
                completeness: quality(item.completeness),
                series: None,
                entries_observed: u32::try_from(item.entries_observed.ok_or(())?.value())
                    .map_err(|_| ())?,
                issue: item.issue.map(issue),
            }),
        };
        components.push(StorageComponentUsage {
            component,
            measurement,
        });
        component_growth.push(StorageUsageGrowth {
            component,
            logical: Some(growth(&item.logical_growth)),
            allocated: Some(growth(&item.allocated_growth)),
        });
    }
    let logical_journal = value
        .logical_journal
        .as_ref()
        .map(|journal| -> Result<LogicalJournalObservation, ()> {
            let usage = match (journal.used_reports, journal.used_bytes, journal.issue) {
                (Some(reports), Some(bytes), None) => Ok(fleet_domain::delivery::JournalUsage {
                    reports: reports.value(),
                    bytes: bytes.value(),
                }),
                _ => Err(journal
                    .issue
                    .map(issue)
                    .unwrap_or(StorageObservationError::Unavailable)),
            };
            Ok(LogicalJournalObservation {
                observed_at: journal.observed_at_ms.and_then(timestamp).ok_or(())?,
                usage,
                limit: fleet_domain::delivery::JournalUsage {
                    reports: journal.limit_reports.value(),
                    bytes: journal.limit_bytes.value(),
                },
                final_reserve: fleet_domain::delivery::JournalUsage {
                    reports: journal.final_reserve_reports.value(),
                    bytes: journal.final_reserve_bytes.value(),
                },
            })
        })
        .transpose()?;
    let snapshot = StorageObservationSnapshot {
        sequence: sequence.value(),
        capacity: StorageCapacityObservation {
            observed_at: capacity_at,
            elapsed: Duration::from_millis(value.capacity_elapsed_ms.ok_or(())?.value()),
            volumes,
            locations,
        },
        usage: StorageUsageObservation {
            observed_at: usage_at,
            elapsed: Duration::from_millis(value.usage_elapsed_ms.ok_or(())?.value()),
            components,
        },
        growth: component_growth,
        logical_journal,
    };
    let mut status = ReadStorageStatus::execute(
        StorageStatusScope::Agent,
        Some(&snapshot),
        Some(settings),
        now,
    );
    if value.completeness == wire::QualityWire::Partial {
        status.completeness = ObservationCompleteness::Partial;
    }
    // Different host clocks or a previously unavailable observation cannot turn
    // an Agent-reported restriction into a healthy current diagnostic.
    preserve_restriction(
        &mut status.state,
        &mut status.reason,
        value.state,
        value.reason,
    );
    for (current, original) in status.volumes.iter_mut().zip(&value.volumes) {
        preserve_restriction(
            &mut current.state,
            &mut current.reason,
            original.state,
            original.reason,
        );
    }
    if status.usage_freshness == StorageFreshness::Fresh {
        status.usage_freshness = match value.usage_freshness {
            wire::FreshnessWire::Fresh => StorageFreshness::Fresh,
            wire::FreshnessWire::Stale => StorageFreshness::Stale,
            wire::FreshnessWire::Unknown => StorageFreshness::Unknown,
            wire::FreshnessWire::InvalidTime => StorageFreshness::InvalidTime,
        };
    }
    Ok(status)
}

/// Reads untrusted stored diagnostics without granting compatibility or task
/// authority. Missing/invalid metadata is an explicit bounded unknown response.
pub(super) fn latest_namespace(raw_metrics: &str, now: SystemTime) -> serde_json::Value {
    let decoded = wire::decode_metrics(raw_metrics);
    if let Ok(value) = &decoded
        && let Ok(status) = project(value, now)
    {
        return crate::storage_http::diagnostic_json(&status);
    }
    let status = ReadStorageStatus::execute(StorageStatusScope::Agent, None, None, now);
    let mut body = crate::storage_http::diagnostic_json(&status);
    body["profile"] = serde_json::Value::Null;
    body["reason"] = serde_json::json!(match decoded {
        Err(wire::StorageMetadataError::Missing | wire::StorageMetadataError::Unsupported) =>
            "unsupported",
        _ => "invalid_observation",
    });
    body
}

#[cfg(test)]
mod tests {
    use crate::*;

    const FIXTURE: &str = include_str!("../../fleet-protocol/tests/fixtures/storage-agent-v1.json");

    #[test]
    fn latest_agent_storage_ages_without_changing_original_telemetry_or_history() {
        let store = SqliteStore::in_memory().unwrap();
        crate::tests::save_test_agent(&store, "agent-1");
        let original = format!(r#"{{"cpu":{{"usage_percent":42}},"fleet_storage":{FIXTURE}}}"#);
        store
            .insert_metrics_snapshot("agent-1", &original, SystemTime::now())
            .unwrap();
        let response: serde_json::Value =
            serde_json::from_str(&latest_metrics("agent-1", &store).unwrap().unwrap()).unwrap();
        assert_eq!(response["body"]["fleet_storage"]["state"], "stale");
        assert_eq!(response["body"]["fleet_storage"]["reason"], "stale");
        assert_eq!(
            response["body"]["fleet_storage"]["capacity_observed_at_ms"],
            "100000"
        );
        assert_eq!(response["body"]["cpu"]["usage_percent"], 42);
        assert_eq!(
            store
                .latest_metrics_snapshot("agent-1")
                .unwrap()
                .unwrap()
                .body,
            original
        );
        let history: serde_json::Value = serde_json::from_str(
            &list_metrics_snapshots("agent-1", "/api/agents/agent-1/metrics", &store).unwrap(),
        )
        .unwrap();
        assert_eq!(
            history["items"][0]["body"]["fleet_storage"]["state"],
            "normal"
        );
        store
            .insert_admin_token_hash(&hash_token("metrics-read-fixture"))
            .unwrap();
        let http=route_request("GET /api/agents/agent-1/metrics/latest HTTP/1.1\r\nAuthorization: Bearer metrics-read-fixture\r\n\r\n",&store).unwrap();
        assert!(http.starts_with("HTTP/1.1 200"));
        assert!(http.contains("Cache-Control: no-store"));
    }

    fn at(ms: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
    }
    fn metadata_body(value: &serde_json::Value) -> String {
        serde_json::json!({"fleet_storage":value}).to_string()
    }

    #[test]
    fn current_read_downgrades_age_and_never_upgrades_an_agent_restriction() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let raw = metadata_body(&fixture);
        for (ms, expected) in [
            (100000, "normal"),
            (145000, "normal"),
            (145001, "stale"),
            (99999, "unknown"),
        ] {
            let result = super::latest_namespace(&raw, at(ms));
            assert_eq!(result["state"], expected, "{result}");
            assert_eq!(result["volumes"][0]["available_bytes"], "900");
        }
        for (old, old_reason) in [
            ("unknown", "unavailable"),
            ("blocked", "low_space"),
            ("stale", "stale"),
        ] {
            let mut value = fixture.clone();
            value["state"] = old.into();
            value["reason"] = old_reason.into();
            let result = super::latest_namespace(&metadata_body(&value), at(100001));
            assert_eq!(result["state"], old);
            assert_eq!(result["reason"], old_reason);
        }
        let mut usage = fixture.clone();
        usage["usage_observed_at_ms"] = "1".into();
        let result = super::latest_namespace(&metadata_body(&usage), at(100000));
        assert_eq!(result["state"], "normal");
        assert_eq!(result["usage_freshness"], "stale");
        for (available, expected) in [("10", "blocked"), ("20", "warning"), ("21", "normal")] {
            let mut value = fixture.clone();
            value["volumes"][0]["available_bytes"] = available.into();
            assert_eq!(
                super::latest_namespace(&metadata_body(&value), at(100001))["state"],
                expected
            );
        }
    }

    #[test]
    fn missing_future_and_bad_namespace_is_explicit_unknown_without_raw_diagnostics() {
        for (raw, reason) in [
            ("{}", "unsupported"),
            (
                r#"{"fleet_storage":{"profile":"future-private-marker"}}"#,
                "unsupported",
            ),
            (
                r#"{"fleet_storage":{"profile":"fleet_storage_v1","private":"private-marker"}}"#,
                "invalid_observation",
            ),
        ] {
            let result = super::latest_namespace(raw, at(100000));
            assert_eq!(result["profile"], serde_json::Value::Null);
            assert_eq!(result["state"], "unknown");
            assert_eq!(result["reason"], reason);
            assert!(result["policy"].is_null());
            assert!(result["components"][0]["logical_bytes"].is_null());
            assert!(!result.to_string().contains("private-marker"));
        }
    }
}

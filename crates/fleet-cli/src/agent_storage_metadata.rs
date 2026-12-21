//! Agent metrics-body storage projection. It reads only the owned monitor cache;
//! no filesystem probe, configuration read or journal connection starts here.

use fleet_application::storage_observation::{STORAGE_SAMPLE_INTERVAL, StorageObservationError};
use fleet_application::storage_status::*;
use fleet_domain::storage_pressure::{GrowthUnknownReason, ObservationCompleteness, StorageGrowth};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

pub(super) fn metadata(runtime: &crate::agent_storage::AgentStorageRuntime) -> Value {
    let snapshot = runtime.client().latest().ok().flatten();
    let status = ReadStorageStatus::execute(
        StorageStatusScope::Agent,
        snapshot.as_deref(),
        Some(runtime.settings()),
        SystemTime::now(),
    );
    encode_status(&status)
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

/// Explicit metrics-body DTO projection; domain/store types are never serialized.
fn encode_status(status: &StorageStatus) -> Value {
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

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_application::storage_observation::LogicalJournalObservation;
    use fleet_domain::delivery::JournalUsage;

    #[test]
    fn agent_metadata_preserves_exact_large_logical_accounting_and_negative_growth() {
        let mut status = ReadStorageStatus::execute(
            StorageStatusScope::Agent,
            None,
            Some(fleet_application::storage_observation::StorageProtectionSettings::default()),
            SystemTime::now(),
        );
        status.components[0].logical_bytes = Some(u64::MAX);
        status.components[0].logical_growth = StorageGrowth::Measured {
            delta_bytes: -i128::from(u64::MAX),
            elapsed: Duration::from_millis(15000),
        };
        status.logical_journal = Some(LogicalJournalObservation {
            observed_at: SystemTime::UNIX_EPOCH + Duration::from_millis(1000),
            usage: Ok(JournalUsage {
                reports: u64::MAX,
                bytes: u64::MAX,
            }),
            limit: JournalUsage {
                reports: 4096,
                bytes: 64 * 1024 * 1024,
            },
            final_reserve: JournalUsage {
                reports: 4,
                bytes: 4 * 1024 * 1024,
            },
        });
        let body = encode_status(&status);
        assert_eq!(body["scope"], "agent");
        assert_eq!(body["state"], "unknown");
        assert_eq!(body["components"][0]["logical_bytes"], u64::MAX.to_string());
        assert_eq!(
            body["components"][0]["logical_growth"]["delta_bytes"],
            format!("-{}", u64::MAX)
        );
        assert_eq!(
            body["logical_journal"]["used_reports"],
            u64::MAX.to_string()
        );
        assert_eq!(body["logical_journal"]["limit_bytes"], "67108864");
        assert_eq!(body["logical_journal"]["final_reserve_bytes"], "4194304");
        assert_eq!(body["logical_journal"]["observed_at_ms"], "1000");
        assert!(body.to_string().len() < 16_384);
    }
}

//! Bounded decoder for the existing Agent metrics storage namespace. Diagnostics
//! never authenticate a session or authorize execution; failures contain no body.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;

pub const MAX_METRICS_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_STORAGE_METADATA_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Body-free decode failures suitable for classified diagnostics.
pub enum StorageMetadataError {
    Missing,
    Unsupported,
    Invalid,
    BudgetExceeded,
}

impl fmt::Display for StorageMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "storage metadata missing",
            Self::Unsupported => "storage metadata unsupported",
            Self::Invalid => "storage metadata invalid",
            Self::BudgetExceeded => "storage metadata budget exceeded",
        })
    }
}
impl std::error::Error for StorageMetadataError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// A canonical decimal string already checked against the full u64 range.
pub struct DecimalU64(u64);
impl DecimalU64 {
    pub fn value(self) -> u64 {
        self.0
    }
}
impl<'de> Deserialize<'de> for DecimalU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DecimalVisitor;
        impl Visitor<'_> for DecimalVisitor {
            type Value = DecimalU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("canonical decimal u64 string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.is_empty()
                    || value.len() > 20
                    || (value.len() > 1 && value.starts_with('0'))
                    || !value.bytes().all(|v| v.is_ascii_digit())
                {
                    return Err(E::custom("invalid decimal integer"));
                }
                value
                    .parse()
                    .map(DecimalU64)
                    .map_err(|_| E::custom("decimal integer out of range"))
            }
        }
        deserializer.deserialize_str(DecimalVisitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// A canonical signed delta whose absolute value fits the full u64 byte range.
pub struct SignedBytes(i128);
impl SignedBytes {
    pub fn value(self) -> i128 {
        self.0
    }
}
impl<'de> Deserialize<'de> for SignedBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SignedVisitor;
        impl Visitor<'_> for SignedVisitor {
            type Value = SignedBytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("canonical signed byte delta string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                let digits = value.strip_prefix('-').unwrap_or(value);
                if value.len() > 21
                    || digits.is_empty()
                    || (digits.len() > 1 && digits.starts_with('0'))
                    || value == "-0"
                    || !digits.bytes().all(|v| v.is_ascii_digit())
                {
                    return Err(E::custom("invalid signed byte delta"));
                }
                let parsed = value
                    .parse::<i128>()
                    .map_err(|_| E::custom("invalid signed byte delta"))?;
                if parsed.unsigned_abs() > u128::from(u64::MAX) {
                    return Err(E::custom("signed byte delta out of range"));
                }
                Ok(SignedBytes(parsed))
            }
        }
        deserializer.deserialize_str(SignedVisitor)
    }
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateWire {
    Normal,
    Warning,
    Blocked,
    Unknown,
    Stale,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonWire {
    LowSpace,
    Unavailable,
    Stale,
    InvalidTime,
    InvalidObservation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityWire {
    Complete,
    Partial,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessWire {
    Fresh,
    Stale,
    Unknown,
    InvalidTime,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueWire {
    Unavailable,
    PermissionDenied,
    MissingPath,
    UnsafePath,
    Unsupported,
    InvalidCapacity,
    TimedOut,
    BudgetExceeded,
    ChangedDuringProbe,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrowthReasonWire {
    FirstSample,
    SeriesChanged,
    Incomplete,
    InvalidTime,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowthWire {
    pub state: String,
    #[serde(deserialize_with = "required_nullable")]
    pub reason: Option<GrowthReasonWire>,
    #[serde(deserialize_with = "required_nullable")]
    pub delta_bytes: Option<SignedBytes>,
    #[serde(deserialize_with = "required_nullable")]
    pub elapsed_ms: Option<DecimalU64>,
}
impl GrowthWire {
    fn valid(&self) -> bool {
        match self.state.as_str() {
            "measured" => {
                self.reason.is_none()
                    && self.delta_bytes.is_some()
                    && self.elapsed_ms.is_some_and(|v| v.value() > 0)
            }
            "unknown" => {
                self.reason.is_some() && self.delta_bytes.is_none() && self.elapsed_ms.is_none()
            }
            _ => false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyWire {
    pub block_bytes: DecimalU64,
    pub warn_bytes: DecimalU64,
    pub sample_interval_ms: DecimalU64,
    pub display_max_age_ms: DecimalU64,
    pub admission_max_age_ms: DecimalU64,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeWire {
    pub id: String,
    pub total_bytes: DecimalU64,
    pub available_bytes: DecimalU64,
    #[serde(deserialize_with = "required_nullable")]
    pub observed_at_ms: Option<DecimalU64>,
    pub state: StateWire,
    #[serde(deserialize_with = "required_nullable")]
    pub reason: Option<ReasonWire>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationWire {
    pub id: String,
    #[serde(deserialize_with = "required_nullable")]
    pub volume_id: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub issue: Option<IssueWire>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentWire {
    pub id: String,
    #[serde(deserialize_with = "required_nullable")]
    pub present: Option<bool>,
    #[serde(deserialize_with = "required_nullable")]
    pub logical_bytes: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub allocated_bytes: Option<DecimalU64>,
    pub completeness: QualityWire,
    #[serde(deserialize_with = "required_nullable")]
    pub entries_observed: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub issue: Option<IssueWire>,
    pub logical_growth: GrowthWire,
    pub allocated_growth: GrowthWire,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalJournalWire {
    #[serde(deserialize_with = "required_nullable")]
    pub observed_at_ms: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub used_reports: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub used_bytes: Option<DecimalU64>,
    pub limit_reports: DecimalU64,
    pub limit_bytes: DecimalU64,
    pub final_reserve_reports: DecimalU64,
    pub final_reserve_bytes: DecimalU64,
    #[serde(deserialize_with = "required_nullable")]
    pub issue: Option<IssueWire>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Existing metrics-body DTO. Use `decode_metrics` for complete semantic/budget
/// validation; direct Serde deserialization checks shape and numeric types only.
pub struct StorageMetadataWire {
    pub profile: String,
    pub scope: String,
    #[serde(deserialize_with = "required_nullable")]
    pub sequence: Option<DecimalU64>,
    pub state: StateWire,
    #[serde(deserialize_with = "required_nullable")]
    pub reason: Option<ReasonWire>,
    pub completeness: QualityWire,
    #[serde(deserialize_with = "required_nullable")]
    pub capacity_observed_at_ms: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub usage_observed_at_ms: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub capacity_elapsed_ms: Option<DecimalU64>,
    #[serde(deserialize_with = "required_nullable")]
    pub usage_elapsed_ms: Option<DecimalU64>,
    pub usage_freshness: FreshnessWire,
    pub policy: PolicyWire,
    pub volumes: Vec<VolumeWire>,
    pub locations: Vec<LocationWire>,
    pub components: Vec<ComponentWire>,
    #[serde(deserialize_with = "required_nullable")]
    pub logical_journal: Option<LogicalJournalWire>,
}

fn valid_state(state: StateWire, reason: Option<ReasonWire>) -> bool {
    match state {
        StateWire::Normal | StateWire::Warning => reason.is_none(),
        StateWire::Blocked => reason == Some(ReasonWire::LowSpace),
        StateWire::Stale => reason == Some(ReasonWire::Stale),
        StateWire::Unknown => matches!(
            reason,
            Some(
                ReasonWire::Unavailable | ReasonWire::InvalidTime | ReasonWire::InvalidObservation
            )
        ),
    }
}
fn valid_alias(id: &str) -> bool {
    matches!(
        id.as_bytes(),
        [b'v', b'o', b'l', b'u', b'm', b'e', b'-', b'1'..=b'8']
    )
}
fn valid(value: &StorageMetadataWire) -> bool {
    let policy = &value.policy;
    value.profile == crate::FLEET_STORAGE_PROFILE
        && value.scope == "agent"
        && valid_state(value.state, value.reason)
        && policy.block_bytes.value() > 0
        && policy.block_bytes.value() < policy.warn_bytes.value()
        && policy.sample_interval_ms.value() == 15000
        && policy.display_max_age_ms.value() == 45000
        && policy.admission_max_age_ms.value() == 1000
        && value.volumes.len() <= 8
        && value.locations.len() == 2
        && value.components.len() == 3
        && match value.sequence {
            None => {
                value.capacity_observed_at_ms.is_none()
                    && value.usage_observed_at_ms.is_none()
                    && value.capacity_elapsed_ms.is_none()
                    && value.usage_elapsed_ms.is_none()
                    && value.volumes.is_empty()
                    && value.state == StateWire::Unknown
            }
            Some(_) => {
                value.capacity_observed_at_ms.is_some()
                    && value.usage_observed_at_ms.is_some()
                    && value.capacity_elapsed_ms.is_some()
                    && value.usage_elapsed_ms.is_some()
            }
        }
        && value.volumes.iter().enumerate().all(|(i, v)| {
            valid_alias(&v.id)
                && !value.volumes[..i].iter().any(|p| p.id == v.id)
                && v.available_bytes.value() <= v.total_bytes.value()
                && valid_state(v.state, v.reason)
                && v.observed_at_ms == value.capacity_observed_at_ms
        })
        && value.locations.iter().enumerate().all(|(i, v)| {
            ["agent_journal", "agent_nonce"].contains(&v.id.as_str())
                && !value.locations[..i].iter().any(|p| p.id == v.id)
                && match &v.volume_id {
                    Some(id) => {
                        v.issue.is_none() && value.volumes.iter().any(|volume| &volume.id == id)
                    }
                    None => v.issue.is_some(),
                }
        })
        && value.components.iter().enumerate().all(|(i, v)| {
            ["agent_journal", "agent_rollback_journal", "agent_nonce"].contains(&v.id.as_str())
                && !value.components[..i].iter().any(|p| p.id == v.id)
                && v.entries_observed.is_none_or(|v| v.value() <= 1024)
                && match v.present {
                    Some(_) => v.entries_observed.is_some(),
                    None => {
                        v.entries_observed.is_none()
                            && v.logical_bytes.is_none()
                            && v.allocated_bytes.is_none()
                            && v.issue.is_some()
                    }
                }
                && (v.completeness == QualityWire::Complete
                    || (v.logical_bytes.is_none() && v.allocated_bytes.is_none()))
                && (v.completeness == QualityWire::Complete
                    || (v.logical_growth.state == "unknown"
                        && v.allocated_growth.state == "unknown"))
                && v.logical_growth.valid()
                && v.allocated_growth.valid()
        })
        && value.logical_journal.as_ref().is_none_or(|v| {
            v.final_reserve_bytes.value() <= v.limit_bytes.value()
                && v.final_reserve_reports.value() <= v.limit_reports.value()
                && if v.issue.is_none() {
                    v.used_reports.is_some() && v.used_bytes.is_some()
                } else {
                    v.used_reports.is_none() && v.used_bytes.is_none()
                }
        })
}

/// Separates the namespace without copying other telemetry, checks its encoded
/// budget before typed allocation, and rejects duplicate/unknown fields. Errors
/// retain neither raw JSON nor Serde's potentially sensitive diagnostic strings.
pub fn decode_metrics(body: &str) -> Result<StorageMetadataWire, StorageMetadataError> {
    if body.len() > MAX_METRICS_BODY_BYTES {
        return Err(StorageMetadataError::BudgetExceeded);
    }
    #[derive(Deserialize)]
    struct Root<'a> {
        #[serde(borrow)]
        fleet_storage: Option<&'a serde_json::value::RawValue>,
    }
    let root: Root<'_> = serde_json::from_str(body).map_err(|_| StorageMetadataError::Invalid)?;
    let raw = root
        .fleet_storage
        .ok_or(StorageMetadataError::Missing)?
        .get();
    if raw.len() > MAX_STORAGE_METADATA_BYTES {
        return Err(StorageMetadataError::BudgetExceeded);
    }
    #[derive(Deserialize)]
    struct Profile<'a> {
        #[serde(borrow)]
        profile: &'a str,
    }
    let profile: Profile<'_> =
        serde_json::from_str(raw).map_err(|_| StorageMetadataError::Invalid)?;
    if profile.profile != crate::FLEET_STORAGE_PROFILE {
        return Err(StorageMetadataError::Unsupported);
    }
    let value: StorageMetadataWire =
        serde_json::from_str(raw).map_err(|_| StorageMetadataError::Invalid)?;
    if valid(&value) {
        Ok(value)
    } else {
        Err(StorageMetadataError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/storage-agent-v1.json");

    fn metrics(metadata: &str) -> String {
        format!(r#"{{"cpu":{{"usage_percent":1}},"fleet_storage":{metadata}}}"#)
    }

    #[test]
    fn supported_metadata_is_typed_without_losing_large_decimal_values() {
        let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        metadata["logical_journal"]["used_bytes"] = u64::MAX.to_string().into();
        let result = decode_metrics(&metrics(&metadata.to_string())).unwrap();
        assert_eq!(
            result.logical_journal.unwrap().used_bytes.unwrap().value(),
            u64::MAX
        );
        assert_eq!(result.policy.block_bytes.value(), 10);
    }

    #[test]
    fn missing_bad_duplicate_or_unsupported_namespace_never_becomes_supported() {
        for body in [
            "{}".into(),
            r#"{"fleet_storage":null}"#.into(),
            r#"{"fleet_storage":false}"#.into(),
            r#"{"fleet_storage":{"profile":"future"}}"#.into(),
            format!(r#"{{"fleet_storage":{FIXTURE},"fleet_storage":{FIXTURE}}}"#),
            metrics(&FIXTURE.replacen(
                "\"profile\": \"fleet_storage_v1\"",
                "\"profile\":\"fleet_storage_v1\",\"profile\":\"fleet_storage_v1\"",
                1,
            )),
        ] {
            assert!(decode_metrics(&body).is_err());
        }
    }

    #[test]
    fn noncanonical_numeric_and_incomplete_required_shape_are_rejected() {
        for value in [
            serde_json::json!(1),
            serde_json::json!("01"),
            serde_json::json!("-0"),
            serde_json::json!("+1"),
            serde_json::json!("1.0"),
            serde_json::json!("18446744073709551616"),
        ] {
            let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
            metadata["sequence"] = value;
            assert!(decode_metrics(&metrics(&metadata.to_string())).is_err());
        }
        for key in [
            "sequence",
            "capacity_observed_at_ms",
            "usage_freshness",
            "logical_journal",
        ] {
            let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
            metadata.as_object_mut().unwrap().remove(key);
            assert!(
                decode_metrics(&metrics(&metadata.to_string())).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn an_existing_component_requires_known_entry_count_instead_of_a_zero_fallback() {
        let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        metadata["components"][0]["entries_observed"] = serde_json::Value::Null;
        assert!(decode_metrics(&metrics(&metadata.to_string())).is_err());
    }

    #[test]
    fn stale_parent_timestamp_cannot_be_hidden_by_a_newer_volume_timestamp() {
        let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        metadata["capacity_observed_at_ms"] = "1".into();
        assert!(decode_metrics(&metrics(&metadata.to_string())).is_err());
    }

    #[test]
    fn size_array_and_duplicate_identity_budgets_are_enforced() {
        for change in 0..4 {
            let mut metadata: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
            match change {
                0 => {
                    metadata["volumes"] = serde_json::json!(vec![metadata["volumes"][0].clone(); 9])
                }
                1 => {
                    metadata["components"] =
                        serde_json::json!(vec![metadata["components"][0].clone(); 17])
                }
                2 => metadata["locations"][1] = metadata["locations"][0].clone(),
                _ => metadata["components"][1] = metadata["components"][0].clone(),
            }
            assert!(decode_metrics(&metrics(&metadata.to_string())).is_err());
        }
        assert!(
            decode_metrics(&metrics(&FIXTURE.replacen(
                '{',
                &format!("{{{}", " ".repeat(16_384)),
                1
            )))
            .is_err()
        );
        assert!(decode_metrics(&" ".repeat(2 * 1024 * 1024 + 1)).is_err());
    }
}

//! Current-session compatibility decoding; reported capacity is never authority.

use serde::Deserialize;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum StorageGuardProfile {
    #[default]
    Unknown,
    Supported,
    Unsupported,
}

#[derive(Deserialize)]
struct MetricsHeader {
    fleet_storage: Option<StorageHeader>,
}

#[derive(Deserialize)]
struct StorageHeader {
    profile: String,
}

/// Non-metrics messages leave compatibility unchanged. A missing or malformed
/// declaration on this session clears support; no persisted snapshot is read.
pub(crate) fn from_message(
    authenticated_agent_id: &str,
    message: &fleet_protocol::WireMessage,
) -> Option<StorageGuardProfile> {
    let fleet_protocol::WirePayload::MetricsSnapshot { agent_id, body } = &message.payload else {
        return None;
    };
    if agent_id != authenticated_agent_id
        || message.agent_id.as_deref() != Some(authenticated_agent_id)
    {
        return Some(StorageGuardProfile::Unsupported);
    }
    Some(match serde_json::from_str::<MetricsHeader>(body) {
        Ok(MetricsHeader {
            fleet_storage: None,
        }) => StorageGuardProfile::Unknown,
        Ok(MetricsHeader {
            fleet_storage: Some(storage),
        }) if storage.profile == fleet_protocol::FLEET_STORAGE_PROFILE => {
            StorageGuardProfile::Supported
        }
        _ => StorageGuardProfile::Unsupported,
    })
}

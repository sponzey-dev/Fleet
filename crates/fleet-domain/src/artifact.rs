//! Artifact metadata invariants shared by producers and receiving interfaces; no storage I/O.
use crate::{AgentId, JobId, TaskId};
use std::fmt::{Display, Formatter};
use std::time::SystemTime;

pub const ARTIFACT_STEP_ID_MAX_BYTES: usize = 256;

/// The wire step identity is bounded by UTF-8 bytes and never contains control characters.
pub fn artifact_step_id_is_valid(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= ARTIFACT_STEP_ID_MAX_BYTES
        && !value.chars().any(char::is_control)
}

/// Allows a durable report disposition only; it grants no artifact publication,
/// terminal transition or execution authority. Callers must supply the canonical
/// Runbook/assignment under their write guard after owner/body validation.
pub fn ordinary_runbook_late_artifact_disposition_allowed(
    runbook: &crate::Runbook,
    status: crate::AssignmentStatus,
    last_error: Option<&str>,
    was_dispatched: bool,
    is_remediation: bool,
) -> bool {
    !runbook.has_secret_references()
        && !is_remediation
        && ((status == crate::AssignmentStatus::Failed
            && last_error == Some("execution_outcome_unknown"))
            || (status == crate::AssignmentStatus::Canceled && was_dispatched))
}

/// A previously dispatched remediation may acknowledge an exact late final
/// without changing execution state or publishing its artifacts.
pub fn remediation_late_final_disposition_allowed(
    status: crate::AssignmentStatus,
    last_error: Option<&str>,
    was_dispatched: bool,
) -> bool {
    was_dispatched
        && ((status == crate::AssignmentStatus::Failed
            && last_error == Some("execution_outcome_unknown"))
            || status == crate::AssignmentStatus::Canceled)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArtifactId(String);

impl ArtifactId {
    pub fn new(value: impl Into<String>) -> Result<Self, ArtifactError> {
        non_empty(value.into(), "artifact id").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactChecksum(String);

impl ArtifactChecksum {
    pub fn sha256(value: impl Into<String>) -> Result<Self, ArtifactError> {
        let value = value.into();
        if value.len() != 64 || !value.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err(ArtifactError::InvalidSha256(value));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    pub fn as_sha256(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactRetentionClass {
    RenderedTemplate,
}

impl ArtifactRetentionClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RenderedTemplate => "rendered_template",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ArtifactError> {
        match value {
            "rendered_template" => Ok(Self::RenderedTemplate),
            value => Err(ArtifactError::UnsupportedRetentionClass(value.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedArtifactMetadata {
    pub id: ArtifactId,
    pub job_id: JobId,
    pub agent_id: AgentId,
    pub task_id: TaskId,
    pub destination: String,
    pub checksum: ArtifactChecksum,
    pub size_bytes: u64,
    pub retention_class: ArtifactRetentionClass,
    pub created_at: SystemTime,
}

impl RenderedArtifactMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: ArtifactId,
        job_id: JobId,
        agent_id: AgentId,
        task_id: TaskId,
        destination: impl Into<String>,
        checksum: ArtifactChecksum,
        size_bytes: u64,
        retention_class: ArtifactRetentionClass,
        created_at: SystemTime,
    ) -> Result<Self, ArtifactError> {
        let destination = non_empty(destination.into(), "artifact destination")?;
        if size_bytes == 0 {
            return Err(ArtifactError::InvalidSizeBytes(size_bytes));
        }
        Ok(Self {
            id,
            job_id,
            agent_id,
            task_id,
            destination,
            checksum,
            size_bytes,
            retention_class,
            created_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactError {
    EmptyField(&'static str),
    InvalidSha256(String),
    InvalidSizeBytes(u64),
    UnsupportedRetentionClass(String),
}

impl Display for ArtifactError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyField(field) => write!(formatter, "{field} cannot be empty"),
            Self::InvalidSha256(value) => write!(formatter, "invalid sha256 checksum: {value}"),
            Self::InvalidSizeBytes(value) => {
                write!(formatter, "artifact size_bytes must be positive: {value}")
            }
            Self::UnsupportedRetentionClass(value) => {
                write!(formatter, "unsupported artifact retention class: {value}")
            }
        }
    }
}

impl std::error::Error for ArtifactError {}

fn non_empty(value: String, field: &'static str) -> Result<String, ArtifactError> {
    if value.trim().is_empty() {
        Err(ArtifactError::EmptyField(field))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_late_artifact_policy_rejects_other_terminal_secret_and_remediation_profiles() {
        let document = "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: public\nselector: role=web\nsteps:\n  - id: config\n    file.template:\n      dest: /owned-only/config\n      content: value\n";
        let ordinary = crate::parse_runbook_document(document).unwrap();
        let secret = crate::parse_runbook_document(&format!(
            "{document}      secretRefs: unused=secret://fixture/value\n"
        ))
        .unwrap();
        use crate::AssignmentStatus::*;
        for status in [
            Queued, Dispatched, Accepted, Started, Succeeded, Failed, Rejected, Canceled, Expired,
        ] {
            for dispatched in [false, true] {
                for reason in [
                    None,
                    Some("execution_outcome_unknown"),
                    Some("unrelated failure"),
                ] {
                    let expected = (status == Failed
                        && reason == Some("execution_outcome_unknown"))
                        || (status == Canceled && dispatched);
                    assert_eq!(
                        ordinary_runbook_late_artifact_disposition_allowed(
                            &ordinary, status, reason, dispatched, false
                        ),
                        expected
                    );
                    assert!(!ordinary_runbook_late_artifact_disposition_allowed(
                        &ordinary, status, reason, dispatched, true
                    ));
                    assert!(!ordinary_runbook_late_artifact_disposition_allowed(
                        &secret, status, reason, dispatched, false
                    ));
                }
            }
        }
    }

    #[test]
    fn remediation_late_final_requires_dispatch_and_exact_terminal_reason() {
        use crate::AssignmentStatus::*;
        for status in [
            Queued, Dispatched, Accepted, Started, Succeeded, Failed, Rejected, Canceled, Expired,
        ] {
            for dispatched in [false, true] {
                for reason in [None, Some("execution_outcome_unknown"), Some("other")] {
                    assert_eq!(
                        remediation_late_final_disposition_allowed(status, reason, dispatched),
                        dispatched
                            && (status == Canceled
                                || (status == Failed
                                    && reason == Some("execution_outcome_unknown")))
                    );
                }
            }
        }
    }

    #[test]
    fn artifact_step_identity_uses_utf8_bytes_and_rejects_empty_or_control_characters() {
        assert!(artifact_step_id_is_valid(&"s".repeat(256)));
        assert!(!artifact_step_id_is_valid(&"s".repeat(257)));
        assert!(artifact_step_id_is_valid(&"é".repeat(128)));
        assert!(!artifact_step_id_is_valid(&format!("{}x", "é".repeat(128))));
        for value in ["", "   ", "step\nname", "step\0name"] {
            assert!(!artifact_step_id_is_valid(value));
        }
    }
    use crate::{AgentId, JobId, TaskId};

    #[test]
    fn rendered_artifact_metadata_requires_valid_fields() {
        let checksum = ArtifactChecksum::sha256(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        let metadata = RenderedArtifactMetadata::new(
            ArtifactId::new("artifact-1").unwrap(),
            JobId::new("job-1").unwrap(),
            AgentId::new("agent-1").unwrap(),
            TaskId::new("task-1").unwrap(),
            "/etc/app.conf",
            checksum,
            42,
            ArtifactRetentionClass::RenderedTemplate,
            SystemTime::UNIX_EPOCH,
        )
        .unwrap();

        assert_eq!(metadata.id.as_str(), "artifact-1");
        assert_eq!(metadata.retention_class.as_str(), "rendered_template");
    }

    #[test]
    fn rejects_invalid_rendered_artifact_metadata() {
        assert_eq!(
            ArtifactId::new(""),
            Err(ArtifactError::EmptyField("artifact id"))
        );
        assert!(matches!(
            ArtifactChecksum::sha256("abc"),
            Err(ArtifactError::InvalidSha256(_))
        ));
        assert!(matches!(
            ArtifactRetentionClass::parse("job_output"),
            Err(ArtifactError::UnsupportedRetentionClass(_))
        ));
        let checksum = ArtifactChecksum::sha256(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        assert!(matches!(
            RenderedArtifactMetadata::new(
                ArtifactId::new("artifact-1").unwrap(),
                JobId::new("job-1").unwrap(),
                AgentId::new("agent-1").unwrap(),
                TaskId::new("task-1").unwrap(),
                "/etc/app.conf",
                checksum,
                0,
                ArtifactRetentionClass::RenderedTemplate,
                SystemTime::UNIX_EPOCH,
            ),
            Err(ArtifactError::InvalidSizeBytes(0))
        ));
    }
}

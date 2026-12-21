//! Canonical task authorization input shared by creation and execution boundaries.
//! This profile deliberately excludes the signature itself and never accepts legacy profiles.

use crate::{CommandTask, DriftCheckTask, JobError, RunbookExecutionTask, TaskEnvelope};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Domain-separated signing profile; the wire protocol version remains separate.
pub const TASK_SIGNING_PROFILE: &str = "fleet-task-context-v1:";

/// Borrowed execution inputs: no rendering, secret resolution or transport serialization.
pub enum TaskSigningInput<'a> {
    Command {
        program: &'a str,
        args: &'a [String],
        timeout: Duration,
        max_output_bytes: usize,
    },
    DriftCheck {
        policy_document: &'a str,
    },
    RunbookExecution {
        runbook_document: &'a str,
        timeout: Duration,
        confirmed_high_risk: bool,
    },
}

impl<'a> From<&'a CommandTask> for TaskSigningInput<'a> {
    fn from(task: &'a CommandTask) -> Self {
        Self::Command {
            program: task.program(),
            args: task.args(),
            timeout: task.timeout(),
            max_output_bytes: task.max_output_bytes(),
        }
    }
}
impl<'a> From<&'a DriftCheckTask> for TaskSigningInput<'a> {
    fn from(task: &'a DriftCheckTask) -> Self {
        Self::DriftCheck {
            policy_document: task.policy_document(),
        }
    }
}
impl<'a> From<&'a RunbookExecutionTask> for TaskSigningInput<'a> {
    fn from(task: &'a RunbookExecutionTask) -> Self {
        // Only approved Runbook assignments are dispatched; this signed acknowledgement
        // does not replace Controller approval authority.
        Self::RunbookExecution {
            runbook_document: task.runbook_document(),
            timeout: task.timeout(),
            confirmed_high_risk: true,
        }
    }
}

/// Produces unambiguous UTF-8 netstrings in fixed field order at wire millisecond precision.
///
/// The existing `payload_hash` wire field carries this full preimage, not a digest.
/// # Errors
/// Rejects timestamps or durations outside the unsigned millisecond wire range.
pub fn task_signing_payload(
    envelope: &TaskEnvelope,
    input: TaskSigningInput<'_>,
) -> Result<String, JobError> {
    fn millis(time: SystemTime) -> Result<u64, JobError> {
        time.duration_since(UNIX_EPOCH)
            .map_err(|_| JobError::InvalidTaskSigningContext)?
            .as_millis()
            .try_into()
            .map_err(|_| JobError::InvalidTaskSigningContext)
    }
    fn timeout_millis(timeout: Duration) -> Result<u64, JobError> {
        timeout
            .as_millis()
            .try_into()
            .map_err(|_| JobError::InvalidTaskSigningContext)
    }
    fn field(output: &mut String, value: &str) {
        output.push_str(&value.len().to_string());
        output.push(':');
        output.push_str(value);
        output.push(',');
    }
    let mut out = TASK_SIGNING_PROFILE.to_owned();
    field(&mut out, envelope.job_id.as_str());
    field(&mut out, envelope.task_id.as_str());
    field(&mut out, envelope.target_agent_id.as_str());
    field(&mut out, &millis(envelope.issued_at)?.to_string());
    field(
        &mut out,
        &millis(envelope.expires_at.as_system_time())?.to_string(),
    );
    field(&mut out, envelope.nonce.as_str());
    match input {
        TaskSigningInput::Command {
            program,
            args,
            timeout,
            max_output_bytes,
        } => {
            field(&mut out, "command");
            field(&mut out, program);
            field(&mut out, &args.len().to_string());
            for arg in args {
                field(&mut out, arg);
            }
            field(&mut out, &timeout_millis(timeout)?.to_string());
            field(&mut out, &max_output_bytes.to_string());
        }
        TaskSigningInput::DriftCheck { policy_document } => {
            field(&mut out, "drift_check");
            field(&mut out, policy_document);
        }
        TaskSigningInput::RunbookExecution {
            runbook_document,
            timeout,
            confirmed_high_risk,
        } => {
            field(&mut out, "runbook_execution");
            field(&mut out, runbook_document);
            field(&mut out, &timeout_millis(timeout)?.to_string());
            field(&mut out, if confirmed_high_risk { "1" } else { "0" });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentId, JobId, TaskExpiry, TaskId, TaskNonce};
    fn envelope() -> TaskEnvelope {
        TaskEnvelope {
            job_id: JobId::new("j").unwrap(),
            task_id: TaskId::new("t").unwrap(),
            target_agent_id: AgentId::new("a").unwrap(),
            issued_at: UNIX_EPOCH + Duration::from_millis(1),
            expires_at: TaskExpiry::new(UNIX_EPOCH + Duration::from_millis(2)),
            nonce: TaskNonce::new("n").unwrap(),
            payload_hash: String::new(),
            signature: None,
        }
    }
    #[test]
    fn signing_profile_has_fixed_utf8_netstring_vector_and_wire_precision() {
        let mut e = envelope();
        let sign = |e: &TaskEnvelope| {
            task_signing_payload(
                e,
                TaskSigningInput::RunbookExecution {
                    runbook_document: "한:",
                    timeout: Duration::from_millis(10),
                    confirmed_high_risk: true,
                },
            )
            .unwrap()
        };
        assert_eq!(
            sign(&e),
            "fleet-task-context-v1:1:j,1:t,1:a,1:1,1:2,1:n,17:runbook_execution,4:한:,2:10,1:1,"
        );
        let before = sign(&e);
        e.issued_at += Duration::from_nanos(999_999);
        assert_eq!(sign(&e), before);
        e.issued_at += Duration::from_nanos(1);
        assert_ne!(sign(&e), before);
    }
    #[test]
    fn signing_profile_rejects_time_and_duration_overflow() {
        let mut e = envelope();
        e.issued_at = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(
            task_signing_payload(
                &e,
                TaskSigningInput::DriftCheck {
                    policy_document: "p"
                }
            ),
            Err(JobError::InvalidTaskSigningContext)
        );
        assert_eq!(
            task_signing_payload(
                &envelope(),
                TaskSigningInput::RunbookExecution {
                    runbook_document: "d",
                    timeout: Duration::MAX,
                    confirmed_high_risk: true
                }
            ),
            Err(JobError::InvalidTaskSigningContext)
        );
    }
    #[test]
    fn signing_profile_separates_argument_boundaries_and_empty_arguments() {
        let e = envelope();
        let sign = |args: &[String]| {
            task_signing_payload(
                &e,
                TaskSigningInput::Command {
                    program: "p",
                    args,
                    timeout: Duration::from_secs(1),
                    max_output_bytes: 1,
                },
            )
            .unwrap()
        };
        assert_ne!(
            sign(&["a\u{1f}b".into(), "c".into()]),
            sign(&["a".into(), "b\u{1f}c".into()])
        );
        assert_ne!(sign(&[]), sign(&["".into()]));
    }
}

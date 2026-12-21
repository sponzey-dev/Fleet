//! Signed-document metadata preflight and body-free final reporting for secret Runbooks.
//! Ordinary artifact bodies use their separate bounded durable report profile.
use super::*;
use fleet_domain::secret_preparation::{
    SECRET_MAX_FINAL_BODY_BYTES, SECRET_MAX_RENDERED_FILE_BYTES,
};
use std::collections::BTreeMap;

pub(super) struct SecretRunbookReportPlan {
    artifacts: BTreeMap<String, fleet_protocol::TaskResultArtifactWire>,
}

struct BoundedJson(Vec<u8>);
impl Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > SECRET_MAX_FINAL_BODY_BYTES)
        {
            return Err(std::io::Error::other("secret metadata size limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_bounded(value: &impl Serialize) -> Result<Vec<u8>, CliError> {
    let mut writer = BoundedJson(Vec::new());
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| CliError::Http("secret metadata encoding or size rejected".to_owned()))?;
    Ok(writer.0)
}

impl SecretRunbookReportPlan {
    /// Allocates stable metadata IDs and proves a worst-case encoded final fits before effects.
    pub(super) fn prepare(runbook: &fleet_domain::Runbook) -> Result<Self, CliError> {
        let mut artifacts = BTreeMap::new();
        let worst_base = AgentTaskResultReport::with_artifacts(
            i32::MIN,
            fleet_protocol::TaskResultStatus::Succeeded,
            &"\0".repeat(1024),
            Vec::new(),
        )
        .with_output_summary(fleet_protocol::delivery_v2::V2OutputSummary {
            stdout_chunks: u64::MAX,
            stderr_chunks: u64::MAX,
            truncated: false,
        });
        let mut encoded_size = encode_bounded(&worst_base)?.len();
        if !runbook.dry_run && !runbook.check_mode {
            for task in &runbook.tasks {
                if let fleet_domain::RunbookTask::FileTemplate(template) = task {
                    if template.dest.len() > SECRET_MAX_FINAL_BODY_BYTES
                        || template.id.len() > SECRET_MAX_FINAL_BODY_BYTES
                    {
                        return Err(CliError::Http(
                            "secret metadata exceeds final report limit".to_owned(),
                        ));
                    }
                    let step_id = format!("{}:template", template.id);
                    if !fleet_domain::artifact_step_id_is_valid(&step_id) {
                        return Err(CliError::Http(
                            "secret artifact step identity rejected".to_owned(),
                        ));
                    }
                    let artifact = fleet_protocol::TaskResultArtifactWire {
                        artifact_id: prefixed_ulid("artifact")?,
                        step_id: step_id.clone(),
                        destination: template.dest.clone(),
                        checksum_sha256: "f".repeat(64),
                        size_bytes: u64::MAX,
                        retention_class: "rendered_template".to_owned(),
                        content_bytes: None,
                    };
                    encoded_size = encoded_size
                        .checked_add(encode_bounded(&artifact)?.len())
                        .and_then(|n| n.checked_add(usize::from(!artifacts.is_empty())))
                        .filter(|n| *n <= SECRET_MAX_FINAL_BODY_BYTES)
                        .ok_or_else(|| {
                            CliError::Http("secret metadata exceeds final report limit".to_owned())
                        })?;
                    if artifacts.insert(step_id, artifact).is_some() {
                        return Err(CliError::Http("secret metadata step conflict".to_owned()));
                    }
                }
            }
        }
        Ok(Self { artifacts })
    }

    pub(super) fn artifacts_for(
        &self,
        report: &fleet_runner::RunbookExecutionReport,
    ) -> Result<Vec<fleet_protocol::TaskResultArtifactWire>, CliError> {
        let mut artifacts = Vec::new();
        for outcome in &report.outcomes {
            if let Some(actual) = &outcome.artifact {
                let mut expected = self
                    .artifacts
                    .get(&actual.step_id)
                    .ok_or_else(|| CliError::Http("secret artifact metadata conflict".to_owned()))?
                    .clone();
                if actual.content_bytes.is_some()
                    || actual.destination != expected.destination
                    || actual.retention_class != expected.retention_class
                    || actual.size_bytes > SECRET_MAX_RENDERED_FILE_BYTES as u64
                    || actual.checksum_sha256.len() != 64
                    || !actual
                        .checksum_sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit())
                {
                    return Err(CliError::Http(
                        "secret artifact metadata rejected".to_owned(),
                    ));
                }
                expected.checksum_sha256.clone_from(&actual.checksum_sha256);
                expected.size_bytes = actual.size_bytes;
                artifacts.push(expected);
            }
        }
        Ok(artifacts)
    }

    /// The trusted runner emits safe failure messages; retain one within the preflight bound.
    pub(super) fn failure_reason(report: &fleet_runner::RunbookExecutionReport) -> &str {
        report
            .outcomes
            .iter()
            .find(|outcome| {
                matches!(
                    outcome.status,
                    fleet_runner::PrimitiveResultStatus::Failed
                        | fleet_runner::PrimitiveResultStatus::Rejected
                        | fleet_runner::PrimitiveResultStatus::Canceled
                )
            })
            .map(|outcome| {
                if !outcome.message.is_empty() && outcome.message.len() <= 1024 {
                    outcome.message.as_str()
                } else {
                    "runbook step failed"
                }
            })
            .unwrap_or("")
    }

    /// Commits only body-free metadata within the pre-reserved final bound.
    /// An uncertain journal response is returned to the owner; it never authorizes rerun.
    pub(super) fn persist_final(
        session: &AgentTaskExecutionSession<'_>,
        envelope: &fleet_domain::TaskEnvelope,
        report: AgentTaskResultReport,
    ) -> Result<(), CliError> {
        use fleet_application::delivery::JournalReport;
        use fleet_domain::delivery::ReportClass;
        if report.artifacts.iter().any(|a| a.content_bytes.is_some()) || report.reason.len() > 1024
        {
            return Err(CliError::Http(
                "secret durable final metadata rejected".to_owned(),
            ));
        }
        let body = encode_bounded(&report)?;
        let key = lifecycle_report_key(
            session.controller_namespace,
            session.config,
            envelope.job_id.as_str(),
            envelope.task_id.as_str(),
            "final-result",
        )?;
        let report = JournalReport::new(key, ReportClass::FinalResult, body)
            .map_err(|error| CliError::Http(error.to_string()))?;
        session
            .journal_client
            .append(&report)
            .map_err(|error| CliError::Http(error.to_string()))?
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .map_err(|error| CliError::Http(error.to_string()))?;
        Ok(())
    }
}

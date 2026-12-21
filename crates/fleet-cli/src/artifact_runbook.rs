//! Bounded pre-effect manifest for ordinary template Runbook result reports.
//! Secret-bearing documents use the separate body-free preparation boundary.
use super::*;
use fleet_application::delivery::JournalReport;
use fleet_domain::delivery::{ReportClass, ReportKey};
use std::collections::BTreeMap;

pub(super) struct ArtifactRunbookReportPlan {
    artifacts: BTreeMap<String, fleet_protocol::TaskResultArtifactWire>,
}

struct BoundedJson {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|size| size > self.maximum)
        {
            return Err(std::io::Error::other("artifact report size limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_bounded(value: &impl Serialize, maximum: usize) -> Result<Vec<u8>, CliError> {
    let mut writer = BoundedJson {
        bytes: Vec::new(),
        maximum,
    };
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| CliError::Http("artifact report encoding or size rejected".to_owned()))?;
    Ok(writer.bytes)
}

/// The final reservation accounts for the UTF-8 ownership tuple and fixed journal
/// digest/metadata overhead in addition to JSON bytes. No quota is enlarged here.
fn final_body_budget(key: &ReportKey) -> Result<usize, CliError> {
    let overhead = JournalReport::new(key.clone(), ReportClass::FinalResult, vec![0])
        .map_err(|error| CliError::Http(error.to_string()))?
        .accounted_bytes()
        - 1;
    let limit = AGENT_JOURNAL_FINAL_RESERVE_BYTES.min(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let body_limit = limit
        .checked_sub(overhead)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            CliError::Http("artifact report identity exceeds final budget".to_owned())
        })?;
    Ok(body_limit.min(fleet_protocol::delivery_v2::MAX_REPORT_BODY_BYTES))
}

fn worst_final_base() -> AgentTaskResultReport {
    AgentTaskResultReport::with_artifacts(
        i32::MIN,
        fleet_protocol::TaskResultStatus::Succeeded,
        "",
        Vec::new(),
    )
    .with_output_summary(fleet_protocol::delivery_v2::V2OutputSummary {
        stdout_chunks: u64::MAX,
        stderr_chunks: u64::MAX,
        truncated: false,
    })
}

impl ArtifactRunbookReportPlan {
    /// Renders and budgets the entire signed ordinary Runbook before any host effect.
    /// Stable IDs and expected bytes are retained only for this execution, not regenerated
    /// on reconnect. The durable final report later owns exact replay bytes.
    pub(super) fn prepare(
        runbook: &fleet_domain::Runbook,
        key: &ReportKey,
    ) -> Result<Self, CliError> {
        if runbook.has_secret_references() {
            return Err(CliError::Http(
                "ordinary artifact plan rejects secret Runbook".to_owned(),
            ));
        }
        let maximum = final_body_budget(key)?;
        let mut encoded_size = encode_bounded(&worst_final_base(), maximum)?.len();
        let mut artifacts = BTreeMap::new();
        for task in &runbook.tasks {
            let fleet_domain::RunbookTask::FileTemplate(template) = task else {
                continue;
            };
            let content = fleet_domain::render_plain_template_content_bounded(
                &template.content,
                &template.variables,
                maximum.saturating_sub(encoded_size),
            )
            .map_err(|_| {
                CliError::Http("ordinary template rendering or size rejected".to_owned())
            })?;
            if runbook.dry_run || runbook.check_mode {
                continue;
            }
            if content.is_empty() {
                return Err(CliError::Http(
                    "empty rendered artifact is not supported".to_owned(),
                ));
            }
            let step_id = format!("{}:template", template.id);
            if !fleet_domain::artifact_step_id_is_valid(&step_id) {
                return Err(CliError::Http("artifact step identity rejected".to_owned()));
            }
            let artifact = fleet_protocol::TaskResultArtifactWire {
                artifact_id: prefixed_ulid("artifact")?,
                step_id: step_id.clone(),
                destination: template.dest.clone(),
                checksum_sha256: Sha256::digest(content.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                size_bytes: content.len() as u64,
                retention_class: "rendered_template".to_owned(),
                content_bytes: Some(content.into_bytes()),
            };
            let remaining = maximum
                .checked_sub(encoded_size + usize::from(!artifacts.is_empty()))
                .ok_or_else(|| CliError::Http("artifact report exceeds final budget".to_owned()))?;
            encoded_size +=
                encode_bounded(&artifact, remaining)?.len() + usize::from(!artifacts.is_empty());
            if artifacts.insert(step_id, artifact).is_some() {
                return Err(CliError::Http("artifact report step conflict".to_owned()));
            }
        }
        Ok(Self { artifacts })
    }

    /// Accounts known lifecycle reports and step summaries before admission.
    /// Template summaries share the Runner's real metadata formatter and use
    /// longest boolean/sequence representations. Other runtime stdout/stderr is
    /// not known here; later storage failures still preserve the committed prefix.
    pub(super) fn known_report_floor(
        &self,
        session: &AgentTaskExecutionSession<'_>,
        envelope: &fleet_domain::TaskEnvelope,
        plan: &fleet_runner::RunbookExecutionPlan,
    ) -> Result<Option<fleet_domain::delivery::JournalUsage>, CliError> {
        if self.artifacts.is_empty() {
            return Ok(None);
        }
        let mut usage = fleet_domain::delivery::JournalUsage::default();
        let mut add = |key: ReportKey, class, body| -> Result<(), CliError> {
            let report =
                JournalReport::new(key, class, body).map_err(|e| CliError::Http(e.to_string()))?;
            usage.reports = usage
                .reports
                .checked_add(1)
                .ok_or_else(|| CliError::Http("Runbook report budget rejected".to_owned()))?;
            usage.bytes = usage
                .bytes
                .checked_add(report.accounted_bytes())
                .ok_or_else(|| CliError::Http("Runbook report budget rejected".to_owned()))?;
            Ok(())
        };
        for (id, body) in [
            (
                "task-ack",
                fleet_protocol::delivery_v2::V2TaskLifecycleReportBody::TaskAck {},
            ),
            (
                "task-started",
                fleet_protocol::delivery_v2::V2TaskLifecycleReportBody::TaskStarted {},
            ),
        ] {
            let key = lifecycle_report_key(
                session.controller_namespace,
                session.config,
                envelope.job_id.as_str(),
                envelope.task_id.as_str(),
                id,
            )?;
            add(
                key,
                ReportClass::Lifecycle,
                encode_bounded(&body, fleet_protocol::delivery_v2::MAX_REPORT_BODY_BYTES)?,
            )?;
        }
        for step in &plan.steps {
            let data = match &step.action {
                fleet_runner::RunbookExecutionAction::FileCopy(spec) if !spec.sensitive => {
                    let metadata =
                        fleet_runner::public_file_copy_audit_metadata(spec, false, false);
                    runbook_step_summary_data(&step.id, Some(false), None, &metadata)
                }
                _ => runbook_step_summary_data(&step.id, None, None, ""),
            };
            let key = lifecycle_report_key(
                session.controller_namespace,
                session.config,
                envelope.job_id.as_str(),
                envelope.task_id.as_str(),
                &format!("output-stdout-{:020}", u64::MAX),
            )?;
            let body = AgentTaskOutputReportBody {
                stream: fleet_protocol::OutputStream::Stdout,
                sequence: u64::MAX,
                data,
            };
            add(
                key,
                ReportClass::Output,
                encode_bounded(&body, fleet_protocol::delivery_v2::MAX_REPORT_BODY_BYTES)?,
            )?;
        }
        Ok(Some(usage))
    }

    pub(super) fn artifacts_for(
        &self,
        report: &fleet_runner::RunbookExecutionReport,
    ) -> Result<Vec<fleet_protocol::TaskResultArtifactWire>, CliError> {
        let mut artifacts = Vec::new();
        let mut seen = HashSet::new();
        for outcome in &report.outcomes {
            let Some(actual) = &outcome.artifact else {
                continue;
            };
            let expected = self
                .artifacts
                .get(&actual.step_id)
                .ok_or_else(|| CliError::Http("artifact result step conflict".to_owned()))?;
            if !seen.insert(&actual.step_id)
                || actual.destination != expected.destination
                || actual.checksum_sha256 != expected.checksum_sha256
                || actual.size_bytes != expected.size_bytes
                || actual.retention_class != expected.retention_class
                || actual.content_bytes != expected.content_bytes
            {
                return Err(CliError::Http(
                    "artifact result differs from prepared manifest".to_owned(),
                ));
            }
            artifacts.push(expected.clone());
        }
        Ok(artifacts)
    }
}

/// Commits exact bounded report bytes through the existing execution-completion
/// transaction. Queue availability is irrelevant; replay alone performs transport.
pub(super) fn persist_final(
    session: &AgentTaskExecutionSession<'_>,
    envelope: &fleet_domain::TaskEnvelope,
    report: AgentTaskResultReport,
) -> Result<(), CliError> {
    let key = lifecycle_report_key(
        session.controller_namespace,
        session.config,
        envelope.job_id.as_str(),
        envelope.task_id.as_str(),
        "final-result",
    )?;
    let body = encode_bounded(&report, final_body_budget(&key)?)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> ReportKey {
        ReportKey::new(&"a".repeat(64), "agent", "job", "task", "final-result").unwrap()
    }
    fn runbook() -> fleet_domain::Runbook {
        fleet_domain::parse_runbook_document("apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: ordinary\nselector: role=web\nsteps:\n  - id: config\n    file.template:\n      dest: /owned-fixture-only/config\n      content: value\n").unwrap()
    }
    #[test]
    fn ordinary_artifact_encoder_checks_exact_json_boundary_and_expansion() {
        for value in ["ascii", "é中\0\"\n"] {
            let expected = serde_json::to_vec(value).unwrap();
            assert!(encode_bounded(&value, expected.len() - 1).is_err());
            assert_eq!(encode_bounded(&value, expected.len()).unwrap(), expected);
            assert_eq!(
                encode_bounded(&value, expected.len() + 1).unwrap(),
                expected
            );
        }
    }
    #[test]
    fn ordinary_artifact_final_budget_accounts_for_exact_identity_and_metadata() {
        let key = key();
        let maximum = final_body_budget(&key).unwrap();
        for (size, fits) in [(maximum - 1, true), (maximum, true), (maximum + 1, false)] {
            let report =
                JournalReport::new(key.clone(), ReportClass::FinalResult, vec![0; size]).unwrap();
            assert_eq!(
                report.accounted_bytes() <= AGENT_JOURNAL_FINAL_RESERVE_BYTES,
                fits
            );
            assert!(size <= fleet_protocol::delivery_v2::MAX_REPORT_BODY_BYTES);
        }
        assert_eq!(
            maximum as u64 + key.parts().iter().map(|p| p.len() as u64).sum::<u64>() + 64,
            AGENT_JOURNAL_FINAL_RESERVE_BYTES
        );
    }
    #[test]
    fn ordinary_artifact_manifest_is_stable_and_matches_actual_runner_bytes() {
        let runbook = runbook();
        let manifest = ArtifactRunbookReportPlan::prepare(&runbook, &key()).unwrap();
        let expected = manifest.artifacts["config:template"].clone();
        let actual = fleet_runner::RunbookArtifactOutcome {
            step_id: expected.step_id.clone(),
            destination: expected.destination.clone(),
            checksum_sha256: expected.checksum_sha256.clone(),
            size_bytes: expected.size_bytes,
            retention_class: expected.retention_class.clone(),
            content_bytes: expected.content_bytes.clone(),
        };
        let plan = fleet_runner::build_runbook_execution_plan(
            &runbook,
            fleet_runner::LinuxPackageManager::Apt,
        )
        .unwrap();
        let mut report = fleet_runner::execute_runbook_execution_plan_with(
            &plan,
            fleet_runner::RunbookExecutionOptions {
                confirmed_high_risk: true,
                ..Default::default()
            },
            |_, _| panic!("no commands"),
            |spec| {
                Ok(fleet_runner::FileCopyResult {
                    changed: true,
                    before_checksum: None,
                    after_checksum: expected.checksum_sha256.clone(),
                    bytes_written: spec.content.len(),
                    audit_metadata: "safe".to_owned(),
                    atomic: true,
                })
            },
        )
        .unwrap();
        assert_eq!(
            manifest.artifacts_for(&report).unwrap(),
            vec![expected.clone()]
        );
        assert_eq!(manifest.artifacts_for(&report).unwrap(), vec![expected]);
        report.outcomes[0].artifact = Some(fleet_runner::RunbookArtifactOutcome {
            content_bytes: Some(b"changed".to_vec()),
            ..actual
        });
        assert!(manifest.artifacts_for(&report).is_err());
    }
    #[test]
    fn ordinary_artifact_empty_result_is_rejected_before_host_effects() {
        let mut runbook = runbook();
        let fleet_domain::RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] else {
            panic!("template")
        };
        template.content.clear();
        assert!(ArtifactRunbookReportPlan::prepare(&runbook, &key()).is_err());
    }
}

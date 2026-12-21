//! Composes one already-admitted Agent task with immutable bootstrap and bounded preparation.
//! Reconnects never reload credentials; provider tokens and rendered values stay task-local.

use super::{AgentTaskRuntimeState, build_agent_runbook_execution_plan_with_provider};
use fleet_agent::{openbao::OpenBaoPreparation, openbao_bootstrap::OpenBaoBootstrap};
use fleet_application::{
    DisabledSecretProvider,
    delivery::ExecutionAdmission,
    secret_preparation::{
        SecretPreparationControl, SecretPreparationMode, SecretPreparationOutcome,
        SecretPreparationRequest, prepare_started_secret_task,
    },
};
use fleet_domain::{
    Runbook, RunbookTask, TaskEnvelope, TemplateVariableValue,
    secret_preparation::{SecretPreparationFailure as Failure, SecretPreparationObservation},
};
use fleet_runner::{LinuxPackageManager, PrimitiveError, RunbookExecutionPlan};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

struct Control<'a> {
    start: Instant,
    runtime: &'a AgentTaskRuntimeState,
    task_id: &'a str,
}

impl SecretPreparationControl for Control<'_> {
    fn observe(&self) -> SecretPreparationObservation {
        SecretPreparationObservation {
            now_ms: self.start.elapsed().as_millis().min(u64::MAX as u128) as u64,
            cancelled: self.runtime.should_cancel(self.task_id),
        }
    }
}

/// Only the caller owning a newly committed StartIntent may invoke this function.
pub(super) fn build_plan(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
    bootstrap: Option<&Arc<OpenBaoBootstrap>>,
    envelope: &TaskEnvelope,
    runtime: &AgentTaskRuntimeState,
    confirmed_high_risk: bool,
) -> Result<RunbookExecutionPlan, PrimitiveError> {
    if !runbook.has_secret_references() || bootstrap.is_none() {
        return build_agent_runbook_execution_plan_with_provider(
            runbook,
            package_manager,
            &DisabledSecretProvider,
        );
    }
    let preview = runbook.dry_run || runbook.check_mode;
    if !preview && !confirmed_high_risk {
        return Err(PrimitiveError::SecretPreparation(Failure::Denied));
    }
    let references: Vec<_> = runbook
        .tasks
        .iter()
        .filter_map(|task| match task {
            RunbookTask::FileTemplate(template) => Some(template),
            _ => None,
        })
        .flat_map(|template| template.variables.values())
        .filter_map(|value| match value {
            TemplateVariableValue::SecretRef(reference) => Some(reference.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let control = Control {
        start: Instant::now(),
        runtime,
        task_id: envelope.task_id.as_str(),
    };
    let remaining_ms = envelope
        .expires_at
        .as_system_time()
        .duration_since(SystemTime::now())
        .map(|remaining| remaining.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    let mut provider = OpenBaoPreparation::new(Arc::clone(
        bootstrap.ok_or(PrimitiveError::SecretPreparation(Failure::Denied))?,
    ));
    let prepared = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: if preview {
                SecretPreparationMode::Preview
            } else {
                SecretPreparationMode::Execute
            },
            references: &references,
            task_remaining_ms: remaining_ms,
        },
        &mut provider,
        &control,
        |values| {
            fleet_runner::build_runbook_execution_plan_with_resolved_secrets(
                runbook,
                package_manager,
                |reference| {
                    values
                        .get(reference)
                        .map(|value| value.expose_secret_for_rendering())
                        .ok_or(fleet_domain::TemplateSecretResolutionFailure::NotFound)
                },
            )
            .map_err(|_| Failure::InvalidValue)
        },
    )
    .map_err(|error| PrimitiveError::SecretPreparation(error.failure))?;
    match prepared {
        SecretPreparationOutcome::Ready(ready) => {
            if envelope.expires_at.is_expired_at(SystemTime::now()) {
                return Err(PrimitiveError::SecretPreparation(Failure::DeadlineExceeded));
            }
            ready
                .into_for_apply(control.observe())
                .map_err(PrimitiveError::SecretPreparation)
        }
        SecretPreparationOutcome::Preview => {
            fleet_runner::build_runbook_validation_plan(runbook, package_manager)
        }
        SecretPreparationOutcome::AlreadyRecorded => Err(PrimitiveError::SecretPreparation(
            Failure::InvalidTransition,
        )),
    }
}

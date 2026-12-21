//! Canonical trusted Drift creation. Capacity evidence is collected by the caller;
//! this adapter performs no observation I/O and grants no human authorization.

use crate::*;
use fleet_application::storage_admission::{NewJobCommitError, NewWorkStorageCheck};
type CommitError = NewJobCommitError<StoreError>;

impl SqliteStore {
    pub(crate) fn persist_trusted_drift_effects(
        &self,
        job: &Job,
        task: &DriftCheckTask,
        assignments: &[TaskEnvelope],
        provenance: Option<&DriftJobProvenance>,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO jobs (
                id, status, risk, approval_requirement, timeout_ms,
                drift_policy_document, drift_policy_id, drift_policy_version, drift_purpose
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                job.id().as_str(),
                job_status_to_str(job.status()),
                task_risk_to_str(job.risk()),
                approval_requirement_to_str(job.approval_requirement()),
                job.timeout().as_millis() as i64,
                task.policy_document(),
                provenance.map(|value| value.policy_id.as_str()),
                provenance.map(|value| i64::from(value.policy_version)),
                provenance.map(|value| value.purpose.as_str()),
            ],
        )?;
        for assignment in assignments {
            sqlite_insert_task_assignment_in_connection(&self.connection, assignment)?;
        }
        Ok(())
    }

    /// Atomically commits a new trusted Job and its exact targets/assignments.
    /// The required check is local retained evidence, never execution authority.
    pub fn commit_new_drift_check_job_record(
        &self,
        job: &Job,
        task: &DriftCheckTask,
        assignments: &[TaskEnvelope],
        provenance: Option<&DriftJobProvenance>,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<(), CommitError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|error| NewJobCommitError::Repository(error.into()))?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        self.persist_trusted_drift_effects(job, task, assignments, provenance)
            .map_err(NewJobCommitError::Repository)?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        transaction
            .commit()
            .map_err(|error| NewJobCommitError::Repository(error.into()))
    }
}

#[cfg(feature = "postgres")]
pub(crate) fn persist_postgres_trusted_drift_effects(
    transaction: &mut ::postgres::Transaction<'_>,
    job: &Job,
    task: &DriftCheckTask,
    assignments: &[TaskEnvelope],
    provenance: Option<&DriftJobProvenance>,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO jobs (
                id, status, risk, approval_requirement, timeout_ms,
                drift_policy_document, drift_policy_id, drift_policy_version, drift_purpose
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &job.id().as_str(),
                &job_status_to_str(job.status()),
                &task_risk_to_str(job.risk()),
                &approval_requirement_to_str(job.approval_requirement()),
                &(job.timeout().as_millis() as i64),
                &task.policy_document(),
                &provenance.map(|value| value.policy_id.as_str()),
                &provenance.map(|value| i64::from(value.policy_version)),
                &provenance.map(|value| value.purpose.as_str()),
            ],
        )
        .map_err(|error| {
            postgres_constraint_or_context(error, "postgres drift job insert failed")
        })?;
    for assignment in assignments {
        postgres_insert_task_assignment_in_transaction(transaction, assignment)?;
    }
    Ok(())
}

#[cfg(feature = "postgres")]
impl PostgresStore {
    /// Canonical trusted creation; the caller provides fresh local capacity evidence.
    pub fn commit_new_drift_check_job_record(
        &mut self,
        job: &Job,
        task: &DriftCheckTask,
        assignments: &[TaskEnvelope],
        provenance: Option<&DriftJobProvenance>,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<(), CommitError> {
        let mut client = self
            .checkout_client()
            .map_err(NewJobCommitError::Repository)?;
        let mut transaction = client.transaction().map_err(|_| {
            NewJobCommitError::Repository(postgres_error("trusted drift transaction unavailable"))
        })?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        persist_postgres_trusted_drift_effects(
            &mut transaction,
            job,
            task,
            assignments,
            provenance,
        )
        .map_err(NewJobCommitError::Repository)?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        transaction.commit().map_err(|_| {
            NewJobCommitError::Repository(postgres_error("trusted drift commit unavailable"))
        })
    }
}

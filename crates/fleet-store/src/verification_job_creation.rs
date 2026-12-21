//! Atomic verification creation shares existing SQL effects while keeping new
//! storage admission separate from idempotent correlation reads and old reports.

use crate::*;
use fleet_application::storage_admission::{NewJobCommitError, NewWorkStorageCheck};
type CommitError = NewJobCommitError<StoreError>;

impl SqliteStore {
    pub(crate) fn persist_new_verification_effects(
        &self,
        input: &AppRemediationVerificationJobPersistenceInput,
    ) -> Result<AppRemediationVerificationJobSave, StoreError> {
        self.connection.execute(
            "INSERT INTO jobs (
                id, status, risk, approval_requirement, timeout_ms,
                drift_policy_document, drift_policy_id, drift_policy_version, drift_purpose
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                input.job.id().as_str(),
                job_status_to_str(input.job.status()),
                task_risk_to_str(input.job.risk()),
                approval_requirement_to_str(input.job.approval_requirement()),
                input.job.timeout().as_millis() as i64,
                input.task.policy_document(),
                input.provenance.policy_id.as_str(),
                i64::from(input.provenance.policy_version),
                input.provenance.purpose.as_str(),
            ],
        )?;
        sqlite_insert_task_assignment_in_connection(&self.connection, &input.assignment)?;
        let inserted = self.connection.execute(
            "INSERT INTO remediation_verification_jobs (remediation_id, job_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![
                input.remediation_id.as_str(),
                input.job.id().as_str(),
                system_time_to_unix_secs(input.audit.occurred_at),
            ],
        )?;
        if inserted != 1 {
            return Err(StoreError::Domain(
                "remediation verification correlation was not created".to_owned(),
            ));
        }
        self.insert_audit(&input.audit)?;
        Ok(AppRemediationVerificationJobSave {
            job_id: input.job.id().as_str().to_owned(),
            created: true,
        })
    }

    /// Existing correlations require no new space and bypass the new-work guard.
    pub fn commit_new_remediation_verification_job_record(
        &self,
        input: &AppRemediationVerificationJobPersistenceInput,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<AppRemediationVerificationJobSave, CommitError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|error| NewJobCommitError::Repository(error.into()))?;
        if let Some(job_id) = self
            .find_remediation_verification_job_id(&input.remediation_id)
            .map_err(NewJobCommitError::Repository)?
        {
            return Ok(AppRemediationVerificationJobSave {
                job_id,
                created: false,
            });
        }
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        let saved = self
            .persist_new_verification_effects(input)
            .map_err(NewJobCommitError::Repository)?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        transaction
            .commit()
            .map_err(|error| NewJobCommitError::Repository(error.into()))?;
        Ok(saved)
    }
}

#[cfg(feature = "postgres")]
pub(crate) fn persist_postgres_verification_effects(
    transaction: &mut ::postgres::Transaction<'_>,
    input: &AppRemediationVerificationJobPersistenceInput,
) -> Result<AppRemediationVerificationJobSave, StoreError> {
    transaction
        .execute(
            "INSERT INTO jobs (
                id, status, risk, approval_requirement, timeout_ms,
                drift_policy_document, drift_policy_id, drift_policy_version, drift_purpose
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &input.job.id().as_str(),
                &job_status_to_str(input.job.status()),
                &task_risk_to_str(input.job.risk()),
                &approval_requirement_to_str(input.job.approval_requirement()),
                &(input.job.timeout().as_millis() as i64),
                &input.task.policy_document(),
                &input.provenance.policy_id,
                &i64::from(input.provenance.policy_version),
                &input.provenance.purpose.as_str(),
            ],
        )
        .map_err(|error| {
            postgres_constraint_or_context(
                error,
                "postgres remediation verification job insert failed",
            )
        })?;
    postgres_insert_task_assignment_in_transaction(transaction, &input.assignment)?;
    transaction
        .execute(
            "INSERT INTO remediation_verification_jobs (remediation_id, job_id, created_at)
             VALUES ($1, $2, $3)",
            &[
                &input.remediation_id,
                &input.job.id().as_str(),
                &system_time_to_unix_secs(input.audit.occurred_at),
            ],
        )
        .map_err(|error| {
            postgres_constraint_or_context(
                error,
                "postgres remediation verification correlation insert failed",
            )
        })?;
    postgres_insert_audit_in_transaction(transaction, &input.audit)?;

    Ok(AppRemediationVerificationJobSave {
        job_id: input.job.id().as_str().to_owned(),
        created: true,
    })
}

#[cfg(feature = "postgres")]
impl PostgresStore {
    /// The row lock serializes competing first verifications; only new writes
    /// invoke the retained-capacity guard. No physical observation runs here.
    pub fn commit_new_remediation_verification_job_record(
        &mut self,
        input: &AppRemediationVerificationJobPersistenceInput,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<AppRemediationVerificationJobSave, CommitError> {
        let mut client = self
            .checkout_client()
            .map_err(NewJobCommitError::Repository)?;
        let mut transaction = client.transaction().map_err(|_| {
            NewJobCommitError::Repository(postgres_error("verification transaction unavailable"))
        })?;
        if transaction
            .query_opt(
                "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE",
                &[&input.remediation_id],
            )
            .map_err(|_| {
                NewJobCommitError::Repository(postgres_error("verification lookup unavailable"))
            })?
            .is_none()
        {
            return Err(NewJobCommitError::Repository(StoreError::NotFound));
        }
        if let Some(row) = transaction
            .query_opt(
                "SELECT job_id FROM remediation_verification_jobs WHERE remediation_id=$1",
                &[&input.remediation_id],
            )
            .map_err(|_| {
                NewJobCommitError::Repository(postgres_error(
                    "verification correlation unavailable",
                ))
            })?
        {
            return Ok(AppRemediationVerificationJobSave {
                job_id: row.get(0),
                created: false,
            });
        }
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        let saved = persist_postgres_verification_effects(&mut transaction, input)
            .map_err(NewJobCommitError::Repository)?;
        storage
            .check_new_work()
            .map_err(NewJobCommitError::Storage)?;
        transaction.commit().map_err(|_| {
            NewJobCommitError::Repository(postgres_error("verification commit unavailable"))
        })?;
        Ok(saved)
    }
}

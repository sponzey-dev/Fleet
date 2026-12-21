//! First-delivery claims recheck current durable eligibility and retained local
//! capacity in one transaction. No physical observation, task transport or signature minting
//! runs here; the binding must be the exact already signed canonical envelope.

use crate::*;
use fleet_application::AssignmentDispatchClaim;
use fleet_application::storage_admission::{NewWorkStorageCheck, StorageAdmissionError};
use fleet_domain::storage_pressure::CapacityBlockReason;

impl SqliteStore {
    pub fn reject_dispatch_assignment_atomic(
        &self,
        task_id: &TaskId,
        now: SystemTime,
        reason: &str,
        remediation: Option<&fleet_application::delivery::ControllerPreparedRemediation>,
        atomic_audit: Option<&AuditEvent>,
    ) -> Result<(), StoreError> {
        if remediation.is_some() != atomic_audit.is_some() {
            return Err(StoreError::Domain(
                "invalid remediation rejection audit".into(),
            ));
        }
        self.run_sqlite_transaction(|| {
            let Some(job_id) = self.find_task_assignment_job_id(task_id.as_str())? else { return Ok(()); };
            let changed = self.update_active_task_assignment_status(task_id.as_str(), AssignmentStatus::Rejected, now, Some(reason))?;
            if !changed { return Ok(()); }
            if let Some(prepared) = remediation {
                let record = &prepared.updated;
                if record.status != "failed" || record.job_id.as_deref() != Some(job_id.as_str()) { return Err(StoreError::Domain("invalid prepared remediation rejection".into())); }
                let changed = self.connection.execute("UPDATE remediation_requests SET status=?1,updated_at=?2 WHERE id=?3 AND job_id=?4 AND agent_id=?5 AND status=?6 AND EXISTS (SELECT 1 FROM task_assignments WHERE id=?7 AND job_id=?4 AND agent_id=?5)", params![record.status, system_time_to_unix_secs(record.updated_at), record.id, job_id, record.agent_id, prepared.expected_status(), task_id.as_str()])?;
                if changed != 1 { return Err(StoreError::Domain("remediation rejection transition changed unexpectedly".into())); }
                self.insert_audit(&prepared.audit)?;
                self.insert_audit(atomic_audit.ok_or_else(|| StoreError::Domain("missing rejection audit".into()))?)?;
            } else if self.find_remediation_request_by_job_id_record(&job_id)?.is_some() {
                return Err(StoreError::Domain("remediation rejection transition missing".into()));
            }
            self.recompute_job_status_from_assignments(&job_id)?;
            Ok(())
        })
    }
    /// Persists dispatch expiry and a matching prepared remediation transition together.
    pub fn expire_dispatch_job_atomic(
        &self,
        job_id: &JobId,
        remediation: Option<&fleet_application::delivery::ControllerPreparedRemediation>,
    ) -> Result<(), StoreError> {
        self.run_sqlite_transaction(|| {
            let changed = self.connection.execute("UPDATE jobs SET status='expired' WHERE id=?1 AND status IN ('queued','running')", [job_id.as_str()])?;
            if changed == 0 { return Ok(()); }
            if let Some(prepared) = remediation {
                let record = &prepared.updated;
                if record.status != "expired" || record.job_id.as_deref() != Some(job_id.as_str()) {
                    return Err(StoreError::Domain("invalid prepared remediation expiry".into()));
                }
                let assignments = self.connection.execute("UPDATE task_assignments SET status='expired',completed_at=?1,last_error='task_expired_before_dispatch' WHERE job_id=?2 AND agent_id=?3 AND status='queued' AND expires_at <= ?1", params![system_time_to_unix_secs(record.updated_at), job_id.as_str(), record.agent_id])?;
                if assignments != 1 { return Err(StoreError::Domain("remediation expiry assignment changed unexpectedly".into())); }
                let changed = self.connection.execute("UPDATE remediation_requests SET status=?1,updated_at=?2 WHERE id=?3 AND job_id=?4 AND agent_id=?5 AND status=?6", params![record.status, system_time_to_unix_secs(record.updated_at), record.id, job_id.as_str(), record.agent_id, prepared.expected_status()])?;
                if changed != 1 { return Err(StoreError::Domain("remediation expiry transition changed unexpectedly".into())); }
                self.insert_audit(&prepared.audit)?;
            } else if self.find_remediation_request_by_job_id_record(job_id.as_str())?.is_some() {
                return Err(StoreError::Domain("remediation expiry transition missing".into()));
            }
            Ok(())
        })
    }
}

#[cfg(feature = "postgres")]
impl PostgresStore {
    pub fn reject_dispatch_assignment_atomic(
        &mut self,
        task_id: &TaskId,
        now: SystemTime,
        reason: &str,
        remediation: Option<&fleet_application::delivery::ControllerPreparedRemediation>,
        atomic_audit: Option<&AuditEvent>,
    ) -> Result<(), StoreError> {
        if remediation.is_some() != atomic_audit.is_some() {
            return Err(StoreError::Domain(
                "invalid remediation rejection audit".into(),
            ));
        }
        let mut client = self.checkout_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| postgres_error("postgres rejection transaction failed"))?;
        let row = tx.query_opt("UPDATE task_assignments SET status='rejected',completed_at=$2,last_error=$3 WHERE id=$1 AND status IN ('queued','dispatched','accepted','started') RETURNING job_id,agent_id", &[&task_id.as_str(), &system_time_to_unix_secs(now), &reason]).map_err(|_| postgres_error("postgres rejection assignment failed"))?;
        let Some(row) = row else {
            return Ok(());
        };
        let job_id: String = row.get(0);
        let agent_id: String = row.get(1);
        if let Some(prepared) = remediation {
            let record = &prepared.updated;
            if record.status != "failed"
                || record.job_id.as_deref() != Some(job_id.as_str())
                || record.agent_id != agent_id
            {
                return Err(StoreError::Domain(
                    "invalid prepared remediation rejection".into(),
                ));
            }
            let changed = tx.execute("UPDATE remediation_requests SET status=$1,updated_at=$2 WHERE id=$3 AND job_id=$4 AND agent_id=$5 AND status=$6", &[&record.status, &system_time_to_unix_secs(record.updated_at), &record.id, &job_id, &agent_id, &prepared.expected_status()]).map_err(|_| postgres_error("postgres remediation rejection failed"))?;
            if changed != 1 {
                return Err(StoreError::Domain(
                    "remediation rejection transition changed unexpectedly".into(),
                ));
            }
            postgres_insert_audit_in_transaction(&mut tx, &prepared.audit)?;
            postgres_insert_audit_in_transaction(
                &mut tx,
                atomic_audit.ok_or_else(|| StoreError::Domain("missing rejection audit".into()))?,
            )?;
        } else if tx
            .query_opt(
                "SELECT 1 FROM remediation_requests WHERE job_id=$1",
                &[&job_id],
            )
            .map_err(|_| postgres_error("postgres remediation rejection lookup failed"))?
            .is_some()
        {
            return Err(StoreError::Domain(
                "remediation rejection transition missing".into(),
            ));
        }
        let max: Option<i64> = tx
            .query_one(
                "SELECT strategy_max_failures FROM jobs WHERE id=$1",
                &[&job_id],
            )
            .map_err(|_| postgres_error("postgres rejection job missing"))?
            .get(0);
        let statuses = tx
            .query(
                "SELECT status FROM task_assignments WHERE job_id=$1",
                &[&job_id],
            )
            .map_err(|_| postgres_error("postgres rejection status query failed"))?
            .into_iter()
            .map(|row| {
                AssignmentStatus::parse(&row.get::<_, String>(0))
                    .ok_or_else(|| StoreError::Domain("invalid assignment status".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let aggregate =
            aggregate_job_status(&statuses, max.and_then(|value| u32::try_from(value).ok()));
        tx.execute(
            "UPDATE jobs SET status=$2 WHERE id=$1",
            &[&job_id, &aggregate.as_str()],
        )
        .map_err(|_| postgres_error("postgres rejection job update failed"))?;
        tx.commit()
            .map_err(|_| postgres_error("postgres rejection commit failed"))
    }
    /// Postgres counterpart of the conditional dispatch-expiry transaction.
    pub fn expire_dispatch_job_atomic(
        &mut self,
        job_id: &JobId,
        remediation: Option<&fleet_application::delivery::ControllerPreparedRemediation>,
    ) -> Result<(), StoreError> {
        let mut client = self.checkout_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| postgres_error("postgres expiry transaction failed"))?;
        let changed = tx
            .execute(
                "UPDATE jobs SET status='expired' WHERE id=$1 AND status IN ('queued','running')",
                &[&job_id.as_str()],
            )
            .map_err(|_| postgres_error("postgres expiry update failed"))?;
        if changed == 0 {
            return Ok(());
        }
        if let Some(prepared) = remediation {
            let record = &prepared.updated;
            if record.status != "expired" || record.job_id.as_deref() != Some(job_id.as_str()) {
                return Err(StoreError::Domain(
                    "invalid prepared remediation expiry".into(),
                ));
            }
            let assignments = tx.execute("UPDATE task_assignments SET status='expired',completed_at=$1,last_error='task_expired_before_dispatch' WHERE job_id=$2 AND agent_id=$3 AND status='queued' AND expires_at <= $1", &[&system_time_to_unix_secs(record.updated_at), &job_id.as_str(), &record.agent_id]).map_err(|_| postgres_error("postgres remediation expiry assignment failed"))?;
            if assignments != 1 {
                return Err(StoreError::Domain(
                    "remediation expiry assignment changed unexpectedly".into(),
                ));
            }
            let changed = tx.execute("UPDATE remediation_requests SET status=$1,updated_at=$2 WHERE id=$3 AND job_id=$4 AND agent_id=$5 AND status=$6", &[&record.status, &system_time_to_unix_secs(record.updated_at), &record.id, &job_id.as_str(), &record.agent_id, &prepared.expected_status()]).map_err(|_| postgres_error("postgres remediation expiry update failed"))?;
            if changed != 1 {
                return Err(StoreError::Domain(
                    "remediation expiry transition changed unexpectedly".into(),
                ));
            }
            postgres_insert_audit_in_transaction(&mut tx, &prepared.audit)?;
        } else if tx
            .query_opt(
                "SELECT 1 FROM remediation_requests WHERE job_id=$1",
                &[&job_id.as_str()],
            )
            .map_err(|_| postgres_error("postgres remediation expiry lookup failed"))?
            .is_some()
        {
            return Err(StoreError::Domain(
                "remediation expiry transition missing".into(),
            ));
        }
        tx.commit()
            .map_err(|_| postgres_error("postgres expiry commit failed"))
    }
}

fn seconds(value: SystemTime) -> Option<i64> {
    value
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs()
        .try_into()
        .ok()
}
fn envelope_seconds(value: SystemTime) -> Option<i64> {
    let value = value.duration_since(UNIX_EPOCH).ok()?;
    if value.subsec_nanos() != 0 {
        return None;
    }
    value.as_secs().try_into().ok()
}
fn invalid_time() -> AssignmentDispatchClaim {
    AssignmentDispatchClaim::DeferredStorage(StorageAdmissionError::new(
        CapacityBlockReason::InvalidTime,
    ))
}

impl SqliteStore {
    /// Commits only one eligible first claim. Existing owner/terminal/cancelled
    /// records and mismatched envelopes are reads, not new-work admission.
    pub fn claim_new_task_assignment_for_dispatch(
        &self,
        envelope: &TaskEnvelope,
        storage: &dyn NewWorkStorageCheck,
        clock: &dyn Fn() -> SystemTime,
    ) -> Result<AssignmentDispatchClaim, StoreError> {
        let (Some(signature), Some(issued), Some(expires)) = (
            envelope.signature.as_ref().map(TaskSignature::as_str),
            envelope_seconds(envelope.issued_at),
            envelope_seconds(envelope.expires_at.as_system_time()),
        ) else {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        };
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let eligible = self
            .connection
            .query_row(
                "SELECT ta.expires_at FROM task_assignments ta
             JOIN jobs j ON j.id=ta.job_id JOIN agents a ON a.id=ta.agent_id
             WHERE ta.id=?1 AND ta.job_id=?2 AND ta.agent_id=?3
               AND ta.nonce=?4 AND ta.payload_hash=?5 AND ta.signature=?6
               AND ta.issued_at=?7 AND ta.expires_at=?8 AND ta.status='queued'
               AND j.status IN ('queued','running') AND a.status!='disabled'",
                params![
                    envelope.task_id.as_str(),
                    envelope.job_id.as_str(),
                    envelope.target_agent_id.as_str(),
                    envelope.nonce.as_str(),
                    envelope.payload_hash,
                    signature,
                    issued,
                    expires
                ],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let Some(deadline) = eligible else {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        };
        let Some(now) = seconds(clock()) else {
            return Ok(invalid_time());
        };
        if now >= deadline {
            return Ok(AssignmentDispatchClaim::Expired);
        }
        if let Err(error) = storage.check_new_work() {
            return Ok(AssignmentDispatchClaim::DeferredStorage(error));
        }
        let changed = self.connection.execute(
            "UPDATE task_assignments SET status='dispatched',dispatched_at=?2,last_error=''
             WHERE id=?1 AND status='queued'",
            params![envelope.task_id.as_str(), now],
        )?;
        if changed != 1 {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        }
        let Some(now) = seconds(clock()) else {
            return Ok(invalid_time());
        };
        if now >= deadline {
            return Ok(AssignmentDispatchClaim::Expired);
        }
        if let Err(error) = storage.check_new_work() {
            return Ok(AssignmentDispatchClaim::DeferredStorage(error));
        }
        transaction.commit()?;
        Ok(AssignmentDispatchClaim::Claimed)
    }
}

#[cfg(feature = "postgres")]
impl PostgresStore {
    /// Locks current task/Job/Agent rows while checking the same first-claim
    /// contract. This is not a multi-controller lease or runtime readiness claim.
    pub fn claim_new_task_assignment_for_dispatch(
        &mut self,
        envelope: &TaskEnvelope,
        storage: &dyn NewWorkStorageCheck,
        clock: &dyn Fn() -> SystemTime,
    ) -> Result<AssignmentDispatchClaim, StoreError> {
        let (Some(signature), Some(issued), Some(expires)) = (
            envelope.signature.as_ref().map(TaskSignature::as_str),
            envelope_seconds(envelope.issued_at),
            envelope_seconds(envelope.expires_at.as_system_time()),
        ) else {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        };
        let mut client = self.checkout_client()?;
        let mut transaction = client
            .transaction()
            .map_err(|_| postgres_error("dispatch claim transaction unavailable"))?;
        let row = transaction
            .query_opt(
                "SELECT ta.expires_at FROM task_assignments ta
             JOIN jobs j ON j.id=ta.job_id JOIN agents a ON a.id=ta.agent_id
             WHERE ta.id=$1 AND ta.job_id=$2 AND ta.agent_id=$3
               AND ta.nonce=$4 AND ta.payload_hash=$5 AND ta.signature=$6
               AND ta.issued_at=$7 AND ta.expires_at=$8 AND ta.status='queued'
               AND j.status IN ('queued','running') AND a.status!='disabled'
             FOR UPDATE OF ta,j,a",
                &[
                    &envelope.task_id.as_str(),
                    &envelope.job_id.as_str(),
                    &envelope.target_agent_id.as_str(),
                    &envelope.nonce.as_str(),
                    &envelope.payload_hash,
                    &signature,
                    &issued,
                    &expires,
                ],
            )
            .map_err(|_| postgres_error("dispatch claim eligibility unavailable"))?;
        let Some(row) = row else {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        };
        let deadline = row
            .try_get::<_, i64>(0)
            .map_err(|_| postgres_error("dispatch claim deadline unavailable"))?;
        let Some(now) = seconds(clock()) else {
            return Ok(invalid_time());
        };
        if now >= deadline {
            return Ok(AssignmentDispatchClaim::Expired);
        }
        if let Err(error) = storage.check_new_work() {
            return Ok(AssignmentDispatchClaim::DeferredStorage(error));
        }
        let changed = transaction
            .execute(
                "UPDATE task_assignments SET status='dispatched',dispatched_at=$2,last_error=''
             WHERE id=$1 AND status='queued'",
                &[&envelope.task_id.as_str(), &now],
            )
            .map_err(|_| postgres_error("dispatch claim write unavailable"))?;
        if changed != 1 {
            return Ok(AssignmentDispatchClaim::NotClaimed);
        }
        let Some(now) = seconds(clock()) else {
            return Ok(invalid_time());
        };
        if now >= deadline {
            return Ok(AssignmentDispatchClaim::Expired);
        }
        if let Err(error) = storage.check_new_work() {
            return Ok(AssignmentDispatchClaim::DeferredStorage(error));
        }
        transaction
            .commit()
            .map_err(|_| postgres_error("dispatch claim commit unavailable"))?;
        Ok(AssignmentDispatchClaim::Claimed)
    }
}

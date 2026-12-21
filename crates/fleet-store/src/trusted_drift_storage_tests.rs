//! Shared trusted-creation contract, with actual SQLite transaction assertions.

use crate::SqliteStore;
use fleet_application::storage_admission::{ObservedStorageAdmission, StorageAdmissionScope};
use fleet_application::storage_observation::{
    StorageCapacityObservation, StorageLocation, StorageLocationCapacity, StorageObservationError,
    StorageProtectionSettings, StorageVolumeCapacity,
};
use fleet_application::{
    AgentRepository, AuditWriter, CreateDriftCheckJob, CreateDriftCheckJobError,
    CreateDriftCheckJobInput, DriftCheckJobRepository, TaskEnvelopeSigner,
};
use fleet_domain::storage_pressure::{CapacityBlockReason, CapacitySample};
use fleet_domain::{
    Agent, AgentFingerprint, AgentId, AgentIdentity, AgentName, AgentPublicKey, AuditEvent,
    DriftJobProvenance,
};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

struct Signer;
impl TaskEnvelopeSigner for Signer {
    type Error = Infallible;
    fn sign(&mut self, _: &str) -> Result<String, Self::Error> {
        Ok("fixture-signature".into())
    }
}
#[derive(Default)]
struct Audit(Vec<AuditEvent>);
impl AuditWriter for Audit {
    type Error = Infallible;
    fn write(&mut self, event: AuditEvent) -> Result<(), Self::Error> {
        self.0.push(event);
        Ok(())
    }
}

/// Identical application/guard contract for the two actual database adapters.
/// The caller separately inspects persisted rows, including rollback effects.
pub(crate) fn assert_guarded_case<R>(store: &mut R, case: &str) -> (String, bool)
where
    R: DriftCheckJobRepository + AgentRepository<Error = crate::StoreError>,
{
    let agent_id = format!("trusted-agent-{case}");
    let job_id = format!("trusted-drift-{case}");
    let identity_suffix = match case {
        "low" => 0,
        "unknown" => 1,
        "stale_at_commit" => 2,
        "warning" => 3,
        "normal" => 4,
        _ => panic!("unknown fixture case"),
    };
    AgentRepository::save(
        store,
        Agent::new(
            AgentId::new(agent_id.clone()).unwrap(),
            AgentName::new(agent_id.clone()).unwrap(),
            AgentIdentity {
                public_key: AgentPublicKey::new(format!("fixture-public-{case}")).unwrap(),
                fingerprint: AgentFingerprint::new(format!("0123456789abcde{identity_suffix}"))
                    .unwrap(),
            },
        ),
    )
    .unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let available = match case {
        "low" => 10,
        "warning" => 11,
        _ => 30,
    };
    let observation = StorageCapacityObservation {
        observed_at: now,
        elapsed: Duration::from_millis(1),
        volumes: vec![StorageVolumeCapacity {
            volume_id: 1,
            capacity: CapacitySample::new(100, available, now).unwrap(),
        }],
        locations: vec![
            StorageLocationCapacity {
                location: StorageLocation::ControllerDatabase,
                volume: Ok(1),
            },
            StorageLocationCapacity {
                location: StorageLocation::ControllerArtifacts,
                volume: if case == "unknown" {
                    Err(StorageObservationError::Unavailable)
                } else {
                    Ok(1)
                },
            },
        ],
    };
    let checks = AtomicUsize::new(0);
    let clock = || {
        if checks.fetch_add(1, Ordering::Relaxed) > 0 && case == "stale_at_commit" {
            now + Duration::from_secs(1) + Duration::from_nanos(1)
        } else {
            now
        }
    };
    let storage = ObservedStorageAdmission::new(
        StorageAdmissionScope::Controller,
        observation,
        StorageProtectionSettings::new(10, 20).unwrap(),
        &clock,
    );
    let mut audit = Audit::default();
    let result = CreateDriftCheckJob::execute(
        store,
        &mut audit,
        &mut Signer,
        CreateDriftCheckJobInput {
            job_id: job_id.clone(),
            target_agent_ids: vec![agent_id],
            policy_document: include_str!("../../../examples/policies/nginx-running.yml").into(),
            provenance: Some(DriftJobProvenance::scheduled("trusted-policy", 7)),
            timeout: Duration::from_secs(30),
            created_by: "scheduled-fixture".into(),
            issued_at: now,
            expires_at: now + Duration::from_secs(120),
            nonce_prefix: job_id.clone(),
            approval_request_id: format!("approval-{job_id}"),
            approval_expires_at: now + Duration::from_secs(120),
        },
        &storage,
    );
    let committed = matches!(case, "normal" | "warning");
    if committed {
        assert!(result.is_ok(), "{case}");
        assert_eq!(checks.load(Ordering::Relaxed), 2);
    } else {
        let expected = match case {
            "low" => CapacityBlockReason::LowSpace,
            "unknown" => CapacityBlockReason::Unavailable,
            _ => CapacityBlockReason::Stale,
        };
        assert!(
            matches!(result, Err(CreateDriftCheckJobError::Storage(error)) if error.reason()==expected),
            "{case}"
        );
        assert!(audit.0.is_empty());
    }
    (job_id, committed)
}

#[test]
fn trusted_drift_creation_rechecks_capacity_at_sqlite_commit_without_partial_effects() {
    for case in ["low", "unknown", "stale_at_commit", "warning", "normal"] {
        let mut store = SqliteStore::in_memory().unwrap();
        let (job_id, committed) = assert_guarded_case(&mut store, case);
        let counts = store.connection.query_row("SELECT (SELECT count(*) FROM jobs),(SELECT count(*) FROM task_assignments),(SELECT count(*) FROM job_targets),(SELECT count(*) FROM approval_requests)", [], |row| Ok((row.get::<_,u64>(0)?,row.get::<_,u64>(1)?,row.get::<_,u64>(2)?,row.get::<_,u64>(3)?))).unwrap();
        assert_eq!(
            counts,
            if committed {
                (1, 1, 1, 0)
            } else {
                (0, 0, 0, 0)
            },
            "{case}"
        );
        if committed {
            let provenance = store.connection.query_row("SELECT drift_policy_id,drift_policy_version,drift_purpose FROM jobs WHERE id=?1", [&job_id], |row| Ok((row.get::<_,String>(0)?, row.get::<_,u32>(1)?,row.get::<_,String>(2)?))).unwrap();
            assert_eq!(
                provenance,
                ("trusted-policy".into(), 7, "evaluation".into())
            );
        }
    }
}

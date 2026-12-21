//! Read-only classification of authenticated reports from canonical stored task input.
//! Incoming artifact flags cannot declare a secret-bearing Job public.
use fleet_domain::delivery::ReportKey;
use std::fmt::{Debug, Display, Formatter};

/// Returned only for the exact stored Agent/Job/Assignment scope.
pub enum StoredReportTask {
    Command,
    DriftCheck,
    RunbookDocument(String),
}
impl Debug for StoredReportTask {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Command => "Command",
            Self::DriftCheck => "DriftCheck",
            Self::RunbookDocument(_) => "RunbookDocument([REDACTED])",
        })
    }
}

/// Reads canonical task input for an exact owned assignment, without staging report bytes.
pub trait ControllerReportSecretPolicyQuery {
    type Error;
    /// Missing or foreign scope returns None; ambiguous task kinds fail closed.
    fn stored_report_task(&self, key: &ReportKey) -> Result<Option<StoredReportTask>, Self::Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerReportSecretPolicy {
    Public,
    SecretBodyOmitted,
}

#[derive(PartialEq, Eq)]
pub enum SecretReportPolicyError<E> {
    IdentityMismatch,
    UnknownAssignment,
    InvalidStoredRunbook,
    SecretBodyRejected,
    Repository(E),
}
impl<E> Display for SecretReportPolicyError<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::IdentityMismatch => "report identity mismatch",
            Self::UnknownAssignment => "report assignment unavailable",
            Self::InvalidStoredRunbook => "stored report Runbook invalid",
            Self::SecretBodyRejected => "secret-bearing report body rejected",
            Self::Repository(_) => "report policy unavailable",
        })
    }
}
impl<E> Debug for SecretReportPolicyError<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}
impl<E> std::error::Error for SecretReportPolicyError<E> {}

pub struct InspectControllerReportSecrets;
impl InspectControllerReportSecrets {
    /// Must run before inbox staging or artifact-body storage, including Some(empty).
    pub fn execute<Q: ControllerReportSecretPolicyQuery>(
        query: &Q,
        authenticated_agent: &str,
        controller_namespace: &str,
        key: &ReportKey,
        body_present: bool,
    ) -> Result<ControllerReportSecretPolicy, SecretReportPolicyError<Q::Error>> {
        let [controller, agent, _, _, _] = key.parts();
        if controller != controller_namespace || agent != authenticated_agent {
            return Err(SecretReportPolicyError::IdentityMismatch);
        }
        let task = query
            .stored_report_task(key)
            .map_err(SecretReportPolicyError::Repository)?
            .ok_or(SecretReportPolicyError::UnknownAssignment)?;
        if let StoredReportTask::RunbookDocument(document) = task {
            let runbook = fleet_domain::parse_runbook_document(&document)
                .map_err(|_| SecretReportPolicyError::InvalidStoredRunbook)?;
            if runbook.has_secret_references() {
                if body_present {
                    return Err(SecretReportPolicyError::SecretBodyRejected);
                }
                return Ok(ControllerReportSecretPolicy::SecretBodyOmitted);
            }
        }
        Ok(ControllerReportSecretPolicy::Public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Query {
        document: Option<String>,
        calls: Cell<usize>,
    }
    impl ControllerReportSecretPolicyQuery for Query {
        type Error = &'static str;
        fn stored_report_task(
            &self,
            _: &ReportKey,
        ) -> Result<Option<StoredReportTask>, Self::Error> {
            self.calls.set(self.calls.get() + 1);
            Ok(self.document.clone().map(StoredReportTask::RunbookDocument))
        }
    }
    fn document() -> String {
        "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: secret-report\nselector: role=web\nsteps:\n  - id: template\n    file.template:\n      dest: /private-test/value\n      content: public\n      secretRefs: unused=secret://fixture/value\n".to_owned()
    }
    fn key() -> ReportKey {
        ReportKey::new("controller", "agent", "job", "task", "final").unwrap()
    }
    #[test]
    fn secret_report_policy_uses_stored_unused_ref_and_denies_any_body() {
        let query = Query {
            document: Some(document()),
            calls: Cell::new(0),
        };
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "agent", "controller", &key(), true),
            Err(SecretReportPolicyError::SecretBodyRejected)
        );
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "agent", "controller", &key(), false),
            Ok(ControllerReportSecretPolicy::SecretBodyOmitted)
        );
    }
    #[test]
    fn secret_report_policy_rejects_identity_before_query_and_invalid_or_missing_source() {
        let mut query = Query {
            document: Some(document()),
            calls: Cell::new(0),
        };
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "foreign", "controller", &key(), false),
            Err(SecretReportPolicyError::IdentityMismatch)
        );
        assert_eq!(query.calls.get(), 0);
        query.document = None;
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "agent", "controller", &key(), false),
            Err(SecretReportPolicyError::UnknownAssignment)
        );
        query.document = Some("invalid-document".to_owned());
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "agent", "controller", &key(), false),
            Err(SecretReportPolicyError::InvalidStoredRunbook)
        );
    }

    #[test]
    fn secret_report_policy_preserves_public_templates_and_redacts_repository_errors() {
        let query = Query {
            document: Some(
                document().replace("      secretRefs: unused=secret://fixture/value\n", ""),
            ),
            calls: Cell::new(0),
        };
        assert_eq!(
            InspectControllerReportSecrets::execute(&query, "agent", "controller", &key(), true),
            Ok(ControllerReportSecretPolicy::Public)
        );
        let error = SecretReportPolicyError::Repository("private-query-fixture");
        assert!(!format!("{error:?} {error}").contains("private-query-fixture"));
    }
}

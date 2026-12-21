//! Agent-owned private-file cleanup composition through the dedicated journal worker.

use super::{AGENT_JOURNAL_COMMIT_TIMEOUT, CliError};
use fleet_agent::journal_worker::{JournalClient, JournalWorkerError};
use fleet_application::delivery::JournalError;
use fleet_domain::secret_preparation::{SecretPreparationFailure, SensitiveFileCleanupParent};
use fleet_runner::sensitive_file::{SensitiveFileError, cleanup_sensitive_file_temps};
use fleet_runner::{FileCopyResult, FileCopySpec, PrimitiveError};
use std::path::PathBuf;

/// Runs only for a newly acquired exclusive journal owner, before task delivery.
/// Live/unsafe stages retain their metadata and can never grant reexecution authority.
pub(super) fn recover(journal: &JournalClient) -> Result<(), CliError> {
    let parents = journal
        .sensitive_parents()
        .and_then(|ticket| ticket.wait(AGENT_JOURNAL_COMMIT_TIMEOUT))
        .map_err(|_| CliError::Http("private file recovery metadata unavailable".to_owned()))?;
    let mut cleared = 0_u64;
    let mut retained = 0_u64;
    for parent in parents {
        match cleanup_sensitive_file_temps(std::path::Path::new(parent.as_str())) {
            Ok(summary) if summary.live == 0 => {
                journal
                    .confirm_sensitive_cleanup(&parent)
                    .and_then(|ticket| ticket.wait(AGENT_JOURNAL_COMMIT_TIMEOUT))
                    .map_err(|_| {
                        CliError::Http("private file recovery confirmation unavailable".to_owned())
                    })?;
                cleared += 1;
            }
            _ => retained += 1,
        }
    }
    if cleared > 0 {
        tracing::info!(
            event = "sensitive_file_recovery_completed",
            cleared_parents = cleared,
            "private temporary file recovery completed"
        );
    }
    if retained > 0 {
        tracing::warn!(
            event = "sensitive_file_recovery_retained",
            retained_parents = retained,
            "private temporary file recovery remains unconfirmed"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn copy_file(
    journal: &JournalClient,
    spec: &FileCopySpec,
) -> Result<FileCopyResult, PrimitiveError> {
    copy_file_with(journal, spec, fleet_runner::copy_file_atomic)
}

pub(super) fn copy_file_with(
    journal: &JournalClient,
    spec: &FileCopySpec,
    apply: impl FnOnce(&FileCopySpec) -> Result<FileCopyResult, PrimitiveError>,
) -> Result<FileCopyResult, PrimitiveError> {
    if !spec.sensitive {
        return apply(spec);
    }
    let parent_path: PathBuf = spec
        .destination
        .parent()
        .ok_or(PrimitiveError::SensitiveFile(
            SensitiveFileError::InvalidPath,
        ))?
        .components()
        .collect();
    let parent = SensitiveFileCleanupParent::new(parent_path.to_str().ok_or(
        PrimitiveError::SensitiveFile(SensitiveFileError::InvalidPath),
    )?)
    .map_err(PrimitiveError::SecretPreparation)?;
    // Validate the protected parent and reclaim any earlier abandoned stage before
    // creating another. A live lock or unconfirmed cleanup cannot accumulate new stages.
    let summary =
        cleanup_sensitive_file_temps(&parent_path).map_err(PrimitiveError::SensitiveFile)?;
    if summary.live != 0 {
        return Err(PrimitiveError::SensitiveFile(
            SensitiveFileError::CleanupUnconfirmed,
        ));
    }
    journal
        .register_sensitive_parent(&parent)
        .and_then(|ticket| ticket.wait(AGENT_JOURNAL_COMMIT_TIMEOUT))
        .map_err(|error| {
            tracing::warn!(
                event = "sensitive_cleanup_registration_failed",
                "private file cleanup registration failed"
            );
            match error {
                JournalWorkerError::Busy
                | JournalWorkerError::RequestTooLarge
                | JournalWorkerError::Repository(JournalError::CapacityExceeded) => {
                    PrimitiveError::SecretPreparation(SecretPreparationFailure::ResourceLimit)
                }
                _ => PrimitiveError::SensitiveFile(SensitiveFileError::CleanupUnconfirmed),
            }
        })?;
    let result = apply(spec);
    let uncertain = matches!(
        &result,
        Err(PrimitiveError::SensitiveFile(
            SensitiveFileError::CleanupUnconfirmed | SensitiveFileError::PublishedDurabilityUnknown
        ))
    );
    if !uncertain
        && journal
            .confirm_sensitive_cleanup(&parent)
            .and_then(|ticket| ticket.wait(AGENT_JOURNAL_COMMIT_TIMEOUT))
            .is_err()
    {
        // The filesystem result remains authoritative: never hide a published file
        // behind a failed metadata release. A retained parent is safe to retry at bootstrap.
        tracing::warn!(
            event = "sensitive_cleanup_metadata_retained",
            "private file cleanup metadata release failed"
        );
    }
    result
}

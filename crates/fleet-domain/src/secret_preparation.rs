//! Pure authorization guards for one admitted secret preparation.
//! Callers supply monotonic observations; this module never reads a clock or holds secrets.

use std::fmt::{Display, Formatter};

pub const SECRET_MAX_REFS: usize = 64;
pub const SECRET_MAX_PATHS: usize = 16;
pub const SECRET_MAX_VALUE_BYTES: usize = 16 * 1024;
pub const SECRET_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const SECRET_MAX_RENDERED_FILE_BYTES: usize = 1024 * 1024;
pub const SECRET_MAX_RENDERED_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const SECRET_MAX_PREPARATION_BYTES: usize = 32 * 1024 * 1024;
pub const SECRET_MAX_FINAL_BODY_BYTES: usize = 512 * 1024;
pub const SECRET_REQUEST_TIMEOUT_MS: u64 = 2_000;
pub const SECRET_PREPARATION_TIMEOUT_MS: u64 = 30_000;
pub const SECRET_CLEANUP_TIMEOUT_MS: u64 = 3_000;
pub const SECRET_MIN_TOKEN_TTL_SECONDS: u64 = 35;
pub const SECRET_MAX_TOKEN_TTL_SECONDS: u64 = 120;

/// Pending cleanup parents are bounded separately from report-body capacity.
pub const SECRET_MAX_CLEANUP_PARENTS: usize = 64;
pub const SECRET_MAX_CLEANUP_PARENT_BYTES: usize = 4096;

/// Non-secret absolute Unix parent metadata, never a rendered payload or task document.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SensitiveFileCleanupParent(String);

impl SensitiveFileCleanupParent {
    pub fn new(value: impl Into<String>) -> Result<Self, SecretPreparationFailure> {
        let value = value.into();
        if value.len() > SECRET_MAX_CLEANUP_PARENT_BYTES {
            return Err(SecretPreparationFailure::ResourceLimit);
        }
        if !value.starts_with('/')
            || value.chars().any(char::is_control)
            || (value != "/"
                && value
                    .split('/')
                    .skip(1)
                    .any(|part| matches!(part, "" | "." | "..")))
        {
            return Err(SecretPreparationFailure::InvalidValue);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SensitiveFileCleanupParent {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SensitiveFileCleanupParent([REDACTED])")
    }
}

/// Safe failure categories contain no reference, destination, credential or provider response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPreparationFailure {
    InvalidTransition,
    ClockMovedBackwards,
    Cancelled,
    DeadlineExceeded,
    ResourceLimit,
    Denied,
    NotFound,
    InvalidValue,
    Authentication,
    Transport,
    RevokeUnconfirmed,
}

impl Display for SecretPreparationFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTransition => "secret preparation transition rejected",
            Self::ClockMovedBackwards => "secret preparation clock rejected",
            Self::Cancelled => "secret preparation cancelled",
            Self::DeadlineExceeded => "secret preparation deadline exceeded",
            Self::ResourceLimit => "secret preparation resource limit exceeded",
            Self::Denied => "secret reference access denied",
            Self::NotFound => "secret value not found",
            Self::InvalidValue => "secret value is invalid",
            Self::Authentication => "secret provider authentication failed",
            Self::Transport => "secret provider request failed",
            Self::RevokeUnconfirmed => "secret preparation token revocation unconfirmed",
        })
    }
}

impl std::error::Error for SecretPreparationFailure {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPreparationPhase {
    Validated,
    Admitted,
    Authenticating,
    Resolving,
    Revoking,
    Ready,
    Applying,
    Completed,
    Failed(SecretPreparationFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPreparationEvent {
    Admit,
    Authenticate,
    AuthenticationConfirmed,
    ResolutionConfirmed,
    RevocationConfirmed,
    BeginApply,
    Applied,
}

/// A relative monotonic timestamp and cancellation sampled by the operation owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretPreparationObservation {
    pub now_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug)]
pub struct SecretPreparation {
    phase: SecretPreparationPhase,
    deadline_ms: u64,
    last_observation_ms: u64,
    cleanup_deadline_ms: Option<u64>,
}

impl SecretPreparation {
    /// Task budget can shorten the fixed preparation deadline, never extend it.
    pub fn new(now_ms: u64, task_remaining_ms: u64) -> Result<Self, SecretPreparationFailure> {
        if task_remaining_ms == 0 {
            return Err(SecretPreparationFailure::DeadlineExceeded);
        }
        let deadline_ms = now_ms
            .checked_add(task_remaining_ms.min(SECRET_PREPARATION_TIMEOUT_MS))
            .ok_or(SecretPreparationFailure::ResourceLimit)?;
        Ok(Self {
            phase: SecretPreparationPhase::Validated,
            deadline_ms,
            last_observation_ms: now_ms,
            cleanup_deadline_ms: None,
        })
    }

    pub fn phase(&self) -> SecretPreparationPhase {
        self.phase
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    pub fn advance(
        &mut self,
        event: SecretPreparationEvent,
        observation: SecretPreparationObservation,
    ) -> Result<(), SecretPreparationFailure> {
        use SecretPreparationEvent as E;
        use SecretPreparationPhase as P;
        self.observe(observation)?;
        let next = match (self.phase, event) {
            (P::Validated, E::Admit) => P::Admitted,
            (P::Admitted, E::Authenticate) => P::Authenticating,
            (P::Authenticating, E::AuthenticationConfirmed) => P::Resolving,
            (P::Resolving, E::ResolutionConfirmed) => P::Revoking,
            (P::Revoking, E::RevocationConfirmed) => P::Ready,
            (P::Ready, E::BeginApply) => P::Applying,
            (P::Applying, E::Applied) => P::Completed,
            _ => {
                self.fail(
                    SecretPreparationFailure::InvalidTransition,
                    observation.now_ms,
                );
                return Err(SecretPreparationFailure::InvalidTransition);
            }
        };
        self.phase = next;
        Ok(())
    }

    /// Samples between I/O stages. A failure consumes authority permanently.
    pub fn observe(
        &mut self,
        observation: SecretPreparationObservation,
    ) -> Result<(), SecretPreparationFailure> {
        if let SecretPreparationPhase::Failed(failure) = self.phase {
            return Err(failure);
        }
        if self.phase == SecretPreparationPhase::Completed {
            return Err(SecretPreparationFailure::InvalidTransition);
        }
        let failure = if observation.now_ms < self.last_observation_ms {
            Some(SecretPreparationFailure::ClockMovedBackwards)
        } else if observation.cancelled {
            Some(SecretPreparationFailure::Cancelled)
        } else if observation.now_ms >= self.deadline_ms {
            Some(SecretPreparationFailure::DeadlineExceeded)
        } else {
            None
        };
        self.last_observation_ms = self.last_observation_ms.max(observation.now_ms);
        if let Some(failure) = failure {
            self.fail(failure, self.last_observation_ms);
            return Err(failure);
        }
        Ok(())
    }

    /// Failure is latched. Later responses may be cleaned up but cannot restore authority.
    pub fn fail(&mut self, failure: SecretPreparationFailure, now_ms: u64) {
        if !matches!(
            self.phase,
            SecretPreparationPhase::Failed(_) | SecretPreparationPhase::Completed
        ) {
            self.phase = SecretPreparationPhase::Failed(failure);
            self.cleanup_deadline_ms = now_ms
                .max(self.last_observation_ms)
                .checked_add(SECRET_CLEANUP_TIMEOUT_MS);
        }
    }

    pub fn cleanup_deadline_ms(&self) -> Option<u64> {
        self.cleanup_deadline_ms
    }
}

/// Charges retained material and conservative temporary parser costs before allocation.
/// This bounds accounted preparation material, not whole-process allocator or TLS RSS.
#[derive(Debug, Default)]
pub struct SecretMaterialBudget {
    used_bytes: usize,
}

/// Per-file and aggregate rendered-content quota for one preparation, before host effects.
#[derive(Debug, Default)]
pub struct SecretRenderBudget {
    rendered_bytes: usize,
}

impl SecretRenderBudget {
    pub fn remaining_file_bytes(&self) -> usize {
        SECRET_MAX_RENDERED_FILE_BYTES.min(SECRET_MAX_RENDERED_TOTAL_BYTES - self.rendered_bytes)
    }

    pub fn commit_file(&mut self, bytes: usize) -> Result<(), SecretPreparationFailure> {
        if bytes > SECRET_MAX_RENDERED_FILE_BYTES {
            return Err(SecretPreparationFailure::ResourceLimit);
        }
        let next = self
            .rendered_bytes
            .checked_add(bytes)
            .filter(|next| *next <= SECRET_MAX_RENDERED_TOTAL_BYTES)
            .ok_or(SecretPreparationFailure::ResourceLimit)?;
        self.rendered_bytes = next;
        Ok(())
    }
}

impl SecretMaterialBudget {
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn reserve(&mut self, bytes: usize) -> Result<(), SecretPreparationFailure> {
        let next = self
            .used_bytes
            .checked_add(bytes)
            .filter(|next| *next <= SECRET_MAX_PREPARATION_BYTES)
            .ok_or(SecretPreparationFailure::ResourceLimit)?;
        self.used_bytes = next;
        Ok(())
    }

    pub fn release(&mut self, bytes: usize) -> Result<(), SecretPreparationFailure> {
        self.used_bytes = self
            .used_bytes
            .checked_sub(bytes)
            .ok_or(SecretPreparationFailure::ResourceLimit)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SecretPreparationEvent as E;
    use SecretPreparationFailure as F;
    use SecretPreparationPhase as P;

    fn at(now_ms: u64) -> SecretPreparationObservation {
        SecretPreparationObservation {
            now_ms,
            cancelled: false,
        }
    }

    fn resolving() -> SecretPreparation {
        let mut p = SecretPreparation::new(100, 60_000).unwrap();
        p.advance(E::Admit, at(100)).unwrap();
        p.advance(E::Authenticate, at(101)).unwrap();
        p.advance(E::AuthenticationConfirmed, at(102)).unwrap();
        p
    }

    #[test]
    fn secret_preparation_revoke_confirmation_is_required_before_apply() {
        let mut p = resolving();
        assert_eq!(p.phase(), P::Resolving);
        p.advance(E::ResolutionConfirmed, at(103)).unwrap();
        assert_eq!(p.phase(), P::Revoking);
        p.advance(E::RevocationConfirmed, at(104)).unwrap();
        assert_eq!(p.phase(), P::Ready);
        p.advance(E::BeginApply, at(105)).unwrap();
        p.advance(E::Applied, at(106)).unwrap();
        assert_eq!(p.phase(), P::Completed);

        let mut p = resolving();
        p.advance(E::ResolutionConfirmed, at(103)).unwrap();
        assert_eq!(p.advance(E::BeginApply, at(104)), Err(F::InvalidTransition));
        assert_eq!(p.phase(), P::Failed(F::InvalidTransition));
    }

    #[test]
    fn secret_preparation_cancelled_revoke_cannot_make_ready() {
        let mut p = resolving();
        p.advance(E::ResolutionConfirmed, at(103)).unwrap();
        assert_eq!(
            p.advance(
                E::RevocationConfirmed,
                SecretPreparationObservation {
                    now_ms: 104,
                    cancelled: true
                }
            ),
            Err(F::Cancelled)
        );
        assert_eq!(
            p.advance(E::RevocationConfirmed, at(105)),
            Err(F::Cancelled)
        );
        assert_eq!(p.phase(), P::Failed(F::Cancelled));
    }

    #[test]
    fn secret_preparation_deadline_is_fixed_and_inclusive() {
        let mut p = resolving();
        assert_eq!(p.deadline_ms(), 30_100);
        p.advance(E::ResolutionConfirmed, at(30_099)).unwrap();
        assert_eq!(
            p.advance(E::RevocationConfirmed, at(30_100)),
            Err(F::DeadlineExceeded)
        );
        assert_eq!(p.phase(), P::Failed(F::DeadlineExceeded));
        let p = SecretPreparation::new(5, 25).unwrap();
        assert_eq!(p.deadline_ms(), 30);
        assert_eq!(
            SecretPreparation::new(0, 0).unwrap_err(),
            F::DeadlineExceeded
        );
        assert_eq!(
            SecretPreparation::new(u64::MAX, 1).unwrap_err(),
            F::ResourceLimit
        );
    }

    #[test]
    fn secret_preparation_failure_and_cleanup_deadline_do_not_renew() {
        let mut p = resolving();
        p.fail(F::RevokeUnconfirmed, 103);
        assert_eq!(p.cleanup_deadline_ms(), Some(3_103));
        p.fail(F::Transport, 5_000);
        assert_eq!(p.phase(), P::Failed(F::RevokeUnconfirmed));
        assert_eq!(p.cleanup_deadline_ms(), Some(3_103));
        assert_eq!(
            p.advance(E::RevocationConfirmed, at(104)),
            Err(F::RevokeUnconfirmed)
        );
    }

    #[test]
    fn secret_preparation_rejects_rollback_and_duplicate_or_unadmitted_steps() {
        let mut p = resolving();
        assert_eq!(
            p.advance(E::ResolutionConfirmed, at(101)),
            Err(F::ClockMovedBackwards)
        );
        assert_eq!(p.phase(), P::Failed(F::ClockMovedBackwards));
        let mut p = SecretPreparation::new(100, 60_000).unwrap();
        assert_eq!(
            p.advance(E::Authenticate, at(100)),
            Err(F::InvalidTransition)
        );
        let mut p = resolving();
        assert_eq!(
            p.advance(E::AuthenticationConfirmed, at(103)),
            Err(F::InvalidTransition)
        );
    }

    #[test]
    fn secret_preparation_material_budget_rejects_overflow_without_changing_charge() {
        let mut budget = SecretMaterialBudget::default();
        budget.reserve(SECRET_MAX_PREPARATION_BYTES).unwrap();
        assert_eq!(budget.reserve(1), Err(F::ResourceLimit));
        assert_eq!(budget.reserve(usize::MAX), Err(F::ResourceLimit));
        assert_eq!(budget.used_bytes(), SECRET_MAX_PREPARATION_BYTES);
        budget.release(SECRET_MAX_PREPARATION_BYTES).unwrap();
        assert_eq!(budget.release(1), Err(F::ResourceLimit));
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn secret_render_budget_keeps_per_file_and_total_bounds_without_failed_charge() {
        let mut budget = SecretRenderBudget::default();
        assert_eq!(
            budget.remaining_file_bytes(),
            SECRET_MAX_RENDERED_FILE_BYTES
        );
        budget.commit_file(SECRET_MAX_RENDERED_FILE_BYTES).unwrap();
        assert_eq!(
            budget.commit_file(SECRET_MAX_RENDERED_FILE_BYTES + 1),
            Err(F::ResourceLimit)
        );
        assert_eq!(
            budget.remaining_file_bytes(),
            SECRET_MAX_RENDERED_FILE_BYTES
        );
        budget.commit_file(SECRET_MAX_RENDERED_FILE_BYTES).unwrap();
        assert_eq!(budget.remaining_file_bytes(), 0);
        assert_eq!(budget.commit_file(1), Err(F::ResourceLimit));
        assert_eq!(budget.commit_file(usize::MAX), Err(F::ResourceLimit));
        assert_eq!(budget.remaining_file_bytes(), 0);
    }
}

#[cfg(test)]
mod cleanup_parent_tests {
    use super::*;
    #[test]
    fn cleanup_parent_has_strict_bounded_path_and_redacted_debug() {
        for path in ["/", "/tmp/private", "/한글/부모"] {
            assert_eq!(
                SensitiveFileCleanupParent::new(path).unwrap().as_str(),
                path
            );
        }
        for path in [
            "",
            "relative",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a/",
            "/a\nvalue",
            "/a\0value",
        ] {
            assert!(SensitiveFileCleanupParent::new(path).is_err());
        }
        assert!(SensitiveFileCleanupParent::new(format!("/{}", "a".repeat(4095))).is_ok());
        assert!(SensitiveFileCleanupParent::new(format!("/{}", "a".repeat(4096))).is_err());
        assert!(
            !format!(
                "{:?}",
                SensitiveFileCleanupParent::new("/synthetic-parent").unwrap()
            )
            .contains("synthetic-parent")
        );
    }
}

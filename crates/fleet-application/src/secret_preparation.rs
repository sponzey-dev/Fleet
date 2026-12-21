//! Owns one admitted secret preparation; adapters receive explicit clock/cancel budgets.
//! No token, transport, filesystem, environment or concrete persistence lives here.

use crate::{ResolvedSecret, delivery::ExecutionAdmission};
use fleet_domain::{
    SecretRef,
    secret_preparation::{
        SECRET_MAX_REFS, SECRET_MAX_VALUE_BYTES, SECRET_REQUEST_TIMEOUT_MS, SecretMaterialBudget,
        SecretPreparation, SecretPreparationEvent as Event, SecretPreparationFailure as Failure,
        SecretPreparationObservation,
    },
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display, Formatter};

/// Process composition supplies a monotonic clock and the existing task-owner cancellation.
pub trait SecretPreparationControl {
    fn observe(&self) -> SecretPreparationObservation;
}

/// A request uses the shorter of its primary/cleanup deadline and the fixed I/O limit.
/// Cleanup ignores cancellation only to revoke; it never grants host-effect authority.
pub struct SecretOperationContext<'a> {
    control: &'a dyn SecretPreparationControl,
    last_observation_ms: Cell<u64>,
    deadline_ms: u64,
    cleanup: bool,
}

impl SecretOperationContext<'_> {
    pub fn remaining_request_ms(&self) -> Result<u64, Failure> {
        self.remaining_ms(false)
    }

    /// Completes an already-issued authentication response for revocation only.
    /// Cancellation is ignored while capturing the token, but the original request
    /// deadline remains fixed. This cannot authorize a fresh request, read or apply.
    pub fn remaining_issued_token_response_ms(&self) -> Result<u64, Failure> {
        self.remaining_ms(true)
    }

    fn remaining_ms(&self, capture_issued_token: bool) -> Result<u64, Failure> {
        let observation = self.control.observe();
        if observation.now_ms < self.last_observation_ms.get() {
            return Err(Failure::ClockMovedBackwards);
        }
        self.last_observation_ms.set(observation.now_ms);
        if observation.cancelled && !self.cleanup && !capture_issued_token {
            return Err(Failure::Cancelled);
        }
        let remaining = self
            .deadline_ms
            .checked_sub(observation.now_ms)
            .filter(|remaining| *remaining > 0)
            .ok_or(Failure::DeadlineExceeded)?;
        Ok(remaining.min(SECRET_REQUEST_TIMEOUT_MS))
    }

    pub fn is_cleanup(&self) -> bool {
        self.cleanup
    }

    /// Returns a current monotonic observation only while this request remains authorized.
    pub fn monotonic_now_ms(&self) -> Result<u64, Failure> {
        self.remaining_request_ms()?;
        Ok(self.last_observation_ms.get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretRevokeOutcome {
    Confirmed,
    NoKnownToken,
}

/// One preparation-scoped provider. Validation is local-only, without auth or I/O.
/// Authenticate is called at most once; implementations retain no token/cache across tasks.
pub trait SecretPreparationProvider {
    fn validate_references(&self, references: &[SecretRef]) -> Result<(), Failure>;
    fn authenticate(&mut self, context: &SecretOperationContext<'_>) -> Result<(), Failure>;
    fn resolve(
        &mut self,
        reference: &SecretRef,
        context: &SecretOperationContext<'_>,
    ) -> Result<ResolvedSecret, Failure>;
    fn revoke(
        &mut self,
        context: &SecretOperationContext<'_>,
    ) -> Result<SecretRevokeOutcome, Failure>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPreparationMode {
    Execute,
    Preview,
}

/// New admission must already have its durable start-intent committed by the execution owner.
/// AlreadyRecorded never authorizes a second provider operation or render.
pub struct SecretPreparationRequest<'a> {
    pub admission: ExecutionAdmission,
    pub mode: SecretPreparationMode,
    pub references: &'a [SecretRef],
    pub task_remaining_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretCleanupStatus {
    NotAttempted,
    Confirmed,
    NoKnownToken,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretPreparationError {
    pub failure: Failure,
    pub cleanup: SecretCleanupStatus,
}

impl Display for SecretPreparationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.failure, formatter)
    }
}

impl std::error::Error for SecretPreparationError {}

pub enum SecretPreparationOutcome<T> {
    AlreadyRecorded,
    Preview,
    Ready(ReadySecretPreparation<T>),
}

impl<T> Debug for SecretPreparationOutcome<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::AlreadyRecorded => "AlreadyRecorded",
            Self::Preview => "Preview",
            Self::Ready(_) => "ReadySecretPreparation([REDACTED])",
        })
    }
}

/// Rendered material is accessible only by consuming the single-use apply guard.
/// Host execution retains its own Job timeout/cancel/report lifecycle after this boundary.
pub struct ReadySecretPreparation<T> {
    preparation: SecretPreparation,
    payload: T,
}

impl<T> Debug for ReadySecretPreparation<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReadySecretPreparation([REDACTED])")
    }
}

impl<T> ReadySecretPreparation<T> {
    pub fn into_for_apply(
        mut self,
        observation: SecretPreparationObservation,
    ) -> Result<T, Failure> {
        self.preparation.advance(Event::BeginApply, observation)?;
        Ok(self.payload)
    }
}

/// Resolves every reference and renders before requiring confirmed revoke-self.
/// A failed/canceled/timed-out preparation returns no rendered payload, even if cleanup succeeds.
pub fn prepare_started_secret_task<P, C, T>(
    request: SecretPreparationRequest<'_>,
    provider: &mut P,
    control: &C,
    render: impl FnOnce(&BTreeMap<SecretRef, ResolvedSecret>) -> Result<T, Failure>,
) -> Result<SecretPreparationOutcome<T>, SecretPreparationError>
where
    P: SecretPreparationProvider,
    C: SecretPreparationControl,
{
    let before_auth_error = |failure| SecretPreparationError {
        failure,
        cleanup: SecretCleanupStatus::NotAttempted,
    };
    if request.admission == ExecutionAdmission::AlreadyRecorded {
        return Ok(SecretPreparationOutcome::AlreadyRecorded);
    }
    let initial = control.observe();
    let mut preparation = SecretPreparation::new(initial.now_ms, request.task_remaining_ms)
        .map_err(before_auth_error)?;
    preparation
        .advance(Event::Admit, initial)
        .map_err(before_auth_error)?;
    let mut unique = BTreeSet::new();
    for reference in request.references {
        if reference.as_str().len() > 512 {
            return Err(before_auth_error(Failure::ResourceLimit));
        }
        unique.insert(reference);
        if unique.len() > SECRET_MAX_REFS {
            return Err(before_auth_error(Failure::ResourceLimit));
        }
    }
    provider
        .validate_references(request.references)
        .map_err(before_auth_error)?;
    if request.mode == SecretPreparationMode::Preview {
        return Ok(SecretPreparationOutcome::Preview);
    }

    let mut auth_attempted = false;
    let mut revoke_confirmed = false;
    let result = (|| {
        preparation.advance(Event::Authenticate, control.observe())?;
        let context = guarded_context(&mut preparation, control)?;
        auth_attempted = true;
        let authenticated = provider.authenticate(&context);
        context.remaining_request_ms()?;
        preparation.observe(control.observe())?;
        authenticated?;
        preparation.advance(Event::AuthenticationConfirmed, control.observe())?;
        let mut values = BTreeMap::new();
        let mut budget = SecretMaterialBudget::default();
        for reference in unique {
            let context = guarded_context(&mut preparation, control)?;
            let resolved = provider.resolve(reference, &context);
            context.remaining_request_ms()?;
            preparation.observe(control.observe())?;
            let resolved = resolved?;
            let bytes = resolved.expose_secret_for_rendering().len();
            if bytes > SECRET_MAX_VALUE_BYTES {
                return Err(Failure::ResourceLimit);
            }
            budget.reserve(bytes)?;
            values.insert(reference.clone(), resolved);
        }
        preparation.observe(control.observe())?;
        let payload = render(&values)?;
        preparation.advance(Event::ResolutionConfirmed, control.observe())?;
        let context = guarded_context(&mut preparation, control)?;
        let revoked = provider.revoke(&context);
        revoke_confirmed = matches!(revoked, Ok(SecretRevokeOutcome::Confirmed));
        context.remaining_request_ms()?;
        preparation.observe(control.observe())?;
        if !revoke_confirmed {
            return Err(Failure::RevokeUnconfirmed);
        }
        preparation.advance(Event::RevocationConfirmed, control.observe())?;
        Ok(payload)
    })();
    match result {
        Ok(payload) => Ok(SecretPreparationOutcome::Ready(ReadySecretPreparation {
            preparation,
            payload,
        })),
        Err(failure) => {
            preparation.fail(failure, control.observe().now_ms);
            let cleanup = if revoke_confirmed {
                SecretCleanupStatus::Confirmed
            } else if auth_attempted {
                cleanup_preparation(provider, control, &preparation)
            } else {
                SecretCleanupStatus::NotAttempted
            };
            Err(SecretPreparationError { failure, cleanup })
        }
    }
}

fn guarded_context<'a>(
    preparation: &mut SecretPreparation,
    control: &'a dyn SecretPreparationControl,
) -> Result<SecretOperationContext<'a>, Failure> {
    let observation = control.observe();
    preparation.observe(observation)?;
    Ok(SecretOperationContext {
        control,
        last_observation_ms: Cell::new(observation.now_ms),
        deadline_ms: preparation.deadline_ms().min(
            observation
                .now_ms
                .checked_add(SECRET_REQUEST_TIMEOUT_MS)
                .ok_or(Failure::ResourceLimit)?,
        ),
        cleanup: false,
    })
}

fn cleanup_preparation<P: SecretPreparationProvider>(
    provider: &mut P,
    control: &dyn SecretPreparationControl,
    preparation: &SecretPreparation,
) -> SecretCleanupStatus {
    let Some(deadline_ms) = preparation.cleanup_deadline_ms() else {
        return SecretCleanupStatus::Unconfirmed;
    };
    let Some(request_deadline_ms) = control
        .observe()
        .now_ms
        .checked_add(SECRET_REQUEST_TIMEOUT_MS)
    else {
        return SecretCleanupStatus::Unconfirmed;
    };
    let context = SecretOperationContext {
        control,
        last_observation_ms: Cell::new(
            deadline_ms.saturating_sub(fleet_domain::secret_preparation::SECRET_CLEANUP_TIMEOUT_MS),
        ),
        deadline_ms: deadline_ms.min(request_deadline_ms),
        cleanup: true,
    };
    if context.remaining_request_ms().is_err() {
        return SecretCleanupStatus::Unconfirmed;
    }
    match provider.revoke(&context) {
        Ok(SecretRevokeOutcome::Confirmed) => SecretCleanupStatus::Confirmed,
        Ok(SecretRevokeOutcome::NoKnownToken) => SecretCleanupStatus::NoKnownToken,
        Err(_) => SecretCleanupStatus::Unconfirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    struct Clock {
        now: Cell<u64>,
        cancelled: Cell<bool>,
    }

    impl Clock {
        fn new() -> Self {
            Self {
                now: Cell::new(100),
                cancelled: Cell::new(false),
            }
        }
    }

    impl SecretPreparationControl for Clock {
        fn observe(&self) -> SecretPreparationObservation {
            SecretPreparationObservation {
                now_ms: self.now.get(),
                cancelled: self.cancelled.get(),
            }
        }
    }

    struct Provider<'a> {
        clock: &'a Clock,
        calls: Rc<RefCell<Vec<&'static str>>>,
        deny: bool,
        resolve_failure: Option<Failure>,
        revoke_failure: bool,
        cancel_on_revoke: bool,
        late_auth: bool,
        no_token: bool,
        oversize: bool,
    }

    impl SecretPreparationProvider for Provider<'_> {
        fn validate_references(&self, _: &[SecretRef]) -> Result<(), Failure> {
            if self.deny {
                Err(Failure::Denied)
            } else {
                Ok(())
            }
        }
        fn authenticate(&mut self, context: &SecretOperationContext<'_>) -> Result<(), Failure> {
            context.remaining_request_ms()?;
            self.calls.borrow_mut().push("auth");
            if self.late_auth {
                self.clock.now.set(30_100);
            }
            Ok(())
        }
        fn resolve(
            &mut self,
            _: &SecretRef,
            context: &SecretOperationContext<'_>,
        ) -> Result<ResolvedSecret, Failure> {
            context.remaining_request_ms()?;
            self.calls.borrow_mut().push("read");
            if let Some(failure) = self.resolve_failure {
                return Err(failure);
            }
            Ok(ResolvedSecret::new(if self.oversize {
                "x".repeat(SECRET_MAX_VALUE_BYTES + 1)
            } else {
                "sentinel-value".to_owned()
            }))
        }
        fn revoke(
            &mut self,
            context: &SecretOperationContext<'_>,
        ) -> Result<SecretRevokeOutcome, Failure> {
            context.remaining_request_ms()?;
            self.calls.borrow_mut().push(if context.is_cleanup() {
                "cleanup"
            } else {
                "revoke"
            });
            if self.cancel_on_revoke {
                self.clock.cancelled.set(true);
            }
            if self.revoke_failure {
                Err(Failure::Transport)
            } else if self.no_token {
                Ok(SecretRevokeOutcome::NoKnownToken)
            } else {
                Ok(SecretRevokeOutcome::Confirmed)
            }
        }
    }

    fn provider(clock: &Clock) -> Provider<'_> {
        Provider {
            clock,
            calls: Rc::default(),
            deny: false,
            resolve_failure: None,
            revoke_failure: false,
            cancel_on_revoke: false,
            late_auth: false,
            no_token: false,
            oversize: false,
        }
    }

    fn refs() -> Vec<SecretRef> {
        vec![SecretRef::parse("secret://app/key").unwrap()]
    }

    fn request(references: &[SecretRef]) -> SecretPreparationRequest<'_> {
        SecretPreparationRequest {
            admission: ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references,
            task_remaining_ms: 60_000,
        }
    }

    #[test]
    fn started_secret_task_reads_renders_revokes_then_consumes_once() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        let references = refs();
        let calls = Rc::clone(&p.calls);
        let ready = prepare_started_secret_task(request(&references), &mut p, &clock, |values| {
            calls.borrow_mut().push("render");
            assert_eq!(
                values[&references[0]].expose_secret_for_rendering(),
                "sentinel-value"
            );
            Ok("sentinel-rendered")
        })
        .unwrap();
        assert!(!format!("{ready:?}").contains("sentinel"));
        assert_eq!(&*calls.borrow(), &["auth", "read", "render", "revoke"]);
        let SecretPreparationOutcome::Ready(ready) = ready else {
            panic!("expected ready")
        };
        assert_eq!(
            ready.into_for_apply(clock.observe()).unwrap(),
            "sentinel-rendered"
        );
        assert_eq!(&*calls.borrow(), &["auth", "read", "render", "revoke"]);
    }

    #[test]
    fn started_secret_task_preview_and_duplicate_make_zero_provider_requests() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        let references = refs();
        let mut r = request(&references);
        r.mode = SecretPreparationMode::Preview;
        assert!(matches!(
            prepare_started_secret_task(r, &mut p, &clock, |_| -> Result<(), Failure> {
                panic!("preview must not render")
            })
            .unwrap(),
            SecretPreparationOutcome::Preview
        ));
        let mut r = request(&references);
        r.admission = ExecutionAdmission::AlreadyRecorded;
        assert!(matches!(
            prepare_started_secret_task(r, &mut p, &clock, |_| -> Result<(), Failure> {
                panic!("duplicate must not render")
            })
            .unwrap(),
            SecretPreparationOutcome::AlreadyRecorded
        ));
        assert!(p.calls.borrow().is_empty());
    }

    #[test]
    fn started_secret_task_unknown_ref_and_initial_cancel_have_zero_requests() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        let references = refs();
        p.deny = true;
        let e = prepare_started_secret_task(request(&references), &mut p, &clock, |_| Ok(()))
            .unwrap_err();
        assert_eq!(e.failure, Failure::Denied);
        assert_eq!(e.cleanup, SecretCleanupStatus::NotAttempted);
        p.deny = false;
        clock.cancelled.set(true);
        let e = prepare_started_secret_task(request(&references), &mut p, &clock, |_| Ok(()))
            .unwrap_err();
        assert_eq!(e.failure, Failure::Cancelled);
        assert!(p.calls.borrow().is_empty());
    }

    #[test]
    fn started_secret_task_revoke_failure_or_unknown_never_returns_payload() {
        for unknown in [false, true] {
            let clock = Clock::new();
            let mut p = provider(&clock);
            p.revoke_failure = !unknown;
            p.no_token = unknown;
            let e =
                prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| Ok("sentinel"))
                    .unwrap_err();
            assert_eq!(e.failure, Failure::RevokeUnconfirmed);
            assert_eq!(
                e.cleanup,
                if unknown {
                    SecretCleanupStatus::NoKnownToken
                } else {
                    SecretCleanupStatus::Unconfirmed
                }
            );
            assert!(!format!("{e:?} {e}").contains("sentinel"));
        }
    }

    #[test]
    fn started_secret_task_cancelled_or_late_success_stays_failed_with_cleanup() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        p.cancel_on_revoke = true;
        let e = prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| Ok("sentinel"))
            .unwrap_err();
        assert_eq!(e.failure, Failure::Cancelled);
        assert_eq!(e.cleanup, SecretCleanupStatus::Confirmed);
        assert_eq!(&*p.calls.borrow(), &["auth", "read", "revoke"]);
        let clock = Clock::new();
        let mut p = provider(&clock);
        p.late_auth = true;
        let e =
            prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| Ok(())).unwrap_err();
        assert_eq!(e.failure, Failure::DeadlineExceeded);
        assert_eq!(&*p.calls.borrow(), &["auth", "cleanup"]);
    }

    #[test]
    fn started_secret_task_read_or_render_failure_cleans_up_and_preserves_failure() {
        for render_failure in [false, true] {
            let clock = Clock::new();
            let mut p = provider(&clock);
            p.revoke_failure = true;
            p.resolve_failure = (!render_failure).then_some(Failure::NotFound);
            let e = prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| {
                Err::<(), _>(Failure::ResourceLimit)
            })
            .unwrap_err();
            assert_eq!(
                e.failure,
                if render_failure {
                    Failure::ResourceLimit
                } else {
                    Failure::NotFound
                }
            );
            assert_eq!(e.cleanup, SecretCleanupStatus::Unconfirmed);
            assert_eq!(&*p.calls.borrow(), &["auth", "read", "cleanup"]);
        }
    }

    #[test]
    fn started_secret_task_oversize_and_duplicate_reference_bounds() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        p.oversize = true;
        let e =
            prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| Ok(())).unwrap_err();
        assert_eq!(e.failure, Failure::ResourceLimit);
        assert_eq!(&*p.calls.borrow(), &["auth", "read", "cleanup"]);
        let clock = Clock::new();
        let mut p = provider(&clock);
        let references = vec![refs()[0].clone(); 128];
        prepare_started_secret_task(request(&references), &mut p, &clock, |values| {
            assert_eq!(values.len(), 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(&*p.calls.borrow(), &["auth", "read", "revoke"]);
    }

    #[test]
    fn started_secret_task_ready_guard_still_observes_cancel_without_reauth() {
        let clock = Clock::new();
        let mut p = provider(&clock);
        let ready = prepare_started_secret_task(request(&refs()), &mut p, &clock, |_| Ok("secret"))
            .unwrap();
        clock.cancelled.set(true);
        let SecretPreparationOutcome::Ready(ready) = ready else {
            panic!("expected ready")
        };
        assert_eq!(
            ready.into_for_apply(clock.observe()),
            Err(Failure::Cancelled)
        );
        assert_eq!(&*p.calls.borrow(), &["auth", "read", "revoke"]);
    }

    #[test]
    fn secret_operation_request_deadline_does_not_restart_when_polled() {
        let clock = Clock::new();
        let mut preparation = SecretPreparation::new(100, 60_000).unwrap();
        let context = guarded_context(&mut preparation, &clock).unwrap();
        assert_eq!(context.remaining_request_ms().unwrap(), 2_000);
        clock.now.set(2_099);
        assert_eq!(context.remaining_request_ms().unwrap(), 1);
        clock.now.set(2_100);
        assert_eq!(
            context.remaining_request_ms(),
            Err(Failure::DeadlineExceeded)
        );
    }
}

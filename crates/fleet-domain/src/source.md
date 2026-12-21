# Fleet Domain Source Index

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `admin_account.rs` | Domain | Defines administrator account state, checked revisions and last-owner/credential-invalidation transitions. | Pure aggregate effects only; Application supplies actor authority and transactionally consistent owner counts and owns persistence/audit. |
| `admin_credential.rs` | Domain | Defines purpose-bound human credentials, fixed expiry, bounded optional PAT labels, revocation, single-use grants and restore authentication mode. | Pure lifecycle; Application supplies current account, human epoch and time inside canonical transactions; adapters own token proof. |
| `admin_identity.rs` | Domain | Defines administrator permissions, validated user identifiers/names and bounded redacted password/verifier values. | Pure validation and role policy; adapters own normalization, hashing and lookup, while Application enforces subject ownership and account state. |
| `agent.rs` | Domain | Defines agent identity, labels, lifecycle, and runtime profile rules. | Pure validation and state transitions; no I/O. |
| `assignment_recovery.rs` | Domain | Assesses overdue dispatched/accepted/started work from Controller dispatch time, execution timeout, and grace. | Pure deadline calculation; uncertain execution never becomes success or reexecution authority. |
| `artifact.rs` | Domain | Defines artifact identity, retention classification, shared producer/receiver step identity validation, metadata invariants and late Runbook/remediation no-effect eligibility. | Pure data validation; no storage access. |
| `audit.rs` | Domain | Defines auditable actors, targets, values, and events. | Pure event construction; no log or database writes. |
| `capability.rs` | Domain | Defines agent capability snapshots and compatibility decisions. | Pure policy evaluation; no system probes. |
| `catalog.rs` | Domain | Defines public catalog identity with validated HTTPS authority, immutable revision, Runbook Job and Policy provenance, sync-operation and activation guards, and document metadata. | Pure validation and transitions; no Git, database, or network access. |
| `certificate.rs` | Domain | Defines certificate lifecycle and revocation state. | Pure state transitions; no TLS or filesystem access. |
| `delivery.rs` | Domain | Defines report classes and acknowledgement matching, reserved capacity and known non-final count/byte admission floor, execution admission/start-intent/result states with interruption reasons, and contiguous per-stream output progress. | Pure rules; DriftEvidence classification carries no policy provenance or execution-success meaning; no authentication, deletion, serialization, execution, or persistence. |
| `job.rs` | Domain | Defines jobs, assignments, task envelopes, and execution state transitions. | Pure execution policy; no dispatch or process I/O. |
| `policy.rs` | Domain | Defines policies, drift reports, verified remediation-origin candidate validation, and remediation rules. | Pure parsing and policy decisions; no persistence or transport access. |
| `runbook.rs` | Domain | Defines Runbook task structures, immutable secret classification, source validation, caller-bounded plain rendering and bounded borrowed template emission. | Pure parsing/policies; caller owns secret resolution and emitted material, with byte checks before emission; no task execution or direct I/O. |
| `secret.rs` | Domain | Defines secret references and safe template boundaries. | Pure reference validation; never resolves secret material. |
| `secret_preparation.rs` | Domain | Defines admitted secret preparation phases, fixed resource budgets, validated/redacted cleanup-parent metadata, monotonic deadline/cancellation guards and failure cleanup bounds. | Pure transitions and checked accounting; no clock reads, token/value material, provider or host I/O. |
| `selector.rs` | Domain | Defines agent selector parsing and matching. | Pure matching; no repository access. |
| `task_signing.rs` | Domain | Defines the versioned canonical task context and execution-input signing preimage. | Pure borrowed inputs and explicit millisecond normalization; no cryptographic, network or persistence I/O. |
| `signing.rs` | Domain | Defines controller signing trust and rotation state. | Pure cryptographic policy state; no key-store I/O. |
| `storage_pressure.rs` | Domain | Defines validated physical-capacity thresholds, fail-closed freshness/admission decisions and exact signed same-series usage changes. | Caller-supplied observations/time/identity only; no space reservation, filesystem/clock reads, task authority or existing-work cancellation. |
| `lib.rs` | Domain | Exposes domain modules and shared domain identity. | No external side effects. |

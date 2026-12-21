# Controller execution boundary test index

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `secret_report_tests.rs` | Test | Verifies public/secret report rejection, remediation artifact classification, terminal-preserving disposition, artifact effects, signed receipt and reopen recovery contracts. | Owned SQLite/filesystem and synthetic signing keys; no real provider, host execution or service changes. |
| `scheduled_drift_storage_tests.rs` | Test | Verifies due-schedule deferral/recovery, fresh observation outside store locks and joined producer cancellation. | Isolated SQLite, synthetic capacity and owned monitor/worker threads; no real capacity measurement or host effects. |
| `verification_storage_tests.rs` | Test | Verifies guarded verification creation, committed result/receipt replay, bounded recovery, active remediation finals and origin-only verification resolution, including authenticated WebSocket and atomic-failure paths. | Prepared-effect and authenticated-handler fixtures use isolated SQLite/signatures with synthetic capacity; no Agent task or real service changes. |
| `dispatch_storage_tests.rs` | Test | Verifies approval/dispatch storage deferral, current-session profile binding/replacement, final enqueue gating backlog recovery after an authenticated WebSocket declaration, and cancellation independent of low/unknown/stale guards. | Actual isolated SQLite/loopback WebSocket, synthetic capacity/session fixtures and joined observer/server; no Agent host execution, real capacity measurement or service changes. |

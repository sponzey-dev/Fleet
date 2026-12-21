# Fleet Runner Source Index

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `lib.rs` | Infrastructure | Runs host command/package/service/file/template primitives, verifies signed envelopes and durable nonce replay, collects drift evidence and preserves observed secret Runbook application/publication results across failure. | Process, filesystem, network probe, and operating-system effects; no Controller store access. |
| `sensitive_file.rs` | Infrastructure | Publishes private secret-bearing files with descriptor-relative paths, bounded material, atomic rename and truthful durability failures; verifies abandoned stage ownership/inodes and preserves live locks. | Unix filesystem and task-lifetime lock; no provider, Controller store or direct-overwrite fallback. |
| `secret_plan_tests.rs` | Test | Verifies secret plan redaction, whole-Runbook body omission, bounded borrowed rendering and provider-free symbolic inspection. | In-process hooks; no provider or host mutation. |
| `process_stream.rs` | Infrastructure | Owns Darwin/Linux command process groups and bounded stdout/stderr polling until exit, cancellation, timeout, or callback failure; sequences chunks contiguously from zero independently per stream. | Spawns/kills/reaps only the new process group while its leader is unreaped; no journal access or restart PID discovery. |

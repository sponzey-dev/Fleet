# Repository script source index

These scripts run local checks, package staging, release verification and
operator rehearsals. They do not own Fleet domain or controller state.

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `test_fleet_controller_shutdown.py` | Test | Checks actual Unix SIGTERM shutdown, store release and offline backup with an explicitly selected native binary. | Owned loopback HTTP/private identities/archive and a reaped child; diagnostics never emitted. |
| [fleet_load/source.md](fleet_load/source.md) | Tooling | Load experiment profile/evidence boundary. | Isolated rootless tests and numeric reports; see child index. |
| `test_fleet_load_oracle.py` | Test | Detects false terminal success, wrong ownership, duplicate effects and broken output prefixes or aggregates. | Deterministic synthetic state only. |
| `fleet_load_gate.py` | Tooling | Runs owned real HTTPS load rehearsals and publishes sanitized evidence. | Rootless private process/credential fixture; no operating services. |
| `test_fleet_load_runtime.py` | Test | Verifies foreign/symlink/active ownership rejection and exceptional child cleanup without touching unrelated processes. | Temporary private directories and harmless owned sleep processes. |
| `test_fleet_load_client.py` | Test | Verifies HTTPS origin/body/redirect boundaries and no ambiguous POST retry. | Mock TLS/HTTP transport; no external requests. |
| `test_fleet_load_workload.py` | Test | Verifies exact synthetic marker/output, disjoint scheduling, stable-ID no-retry and resource stop budgets. | Owned harmless temporary probes; no Fleet service or external requests. |
| `test_fleet_load_probes.py` | Test | Checks numeric owner probe version/field/unit rejection and ANSI parsing without retaining raw diagnostic text. | Deterministic text only; no product process or network. |
| `test_fleet_load_acceptance.py` | Test | Rejects missing/weakened performance policy, insufficient improvement, regressions and incomparable runs. | Pure synthetic numeric evidence; no real load or credentials. |
| `test_fleet_load_baseline.py` | Test | Rejects missing/inconsistent canonical, request, output, storage, resource and repeated evidence or overwrite. | Synthetic numeric report fixtures and exclusive temporary baseline files. |
| `test_fleet_load_contract.py` | Test | Rejects mutable/invalid workloads, mismatched evidence, hidden failures and baseline overwrite. | Temporary numeric JSON only; no Fleet data or network. |
| `test_manual_admin_identity_smoke.py` | Test | Verifies implicit-reset preservation, owned-child cleanup, nested Controller lease/symlink rejection and embedded contract build-proof invalidation. | Isolated temporary fixtures, local flock and mocked builds only; no real Fleet data, process, VM or service. |
| `test_hardening_environment_guards.py` | Test | Verifies known child-fixture environment reads, path-scoped exceptions and rejection of production reads, unknown fixture variables and mutation. | Minimal temporary source trees and a copied audit script; reaching a later missing gate is separate from full repository audit success. |
| `check_linux_glibc_baseline.sh` | Tooling | Checks Linux release binary baseline | Inspects binary metadata |
| `catalog_performance_gate.sh` | Tooling | Runs the catalog timing CLI | Forwards arguments to the Python recorder and verifier |
| `catalog_performance_gate.py` | Tooling | Measures the catalog fixture and compares compatible timing reports | Resolves a locked Cargo build, runs the Rust harness directly and reads/writes report JSON |
| `hardening_audit.sh` | Tooling | Audits source and package hardening invariants | Reads repository files |
| `manual_linux_nginx_runbook_smoke.sh` | Tooling | Rehearses Linux nginx runbook behavior | Manual privileged host actions |
| `manual_npm_registry_smoke.sh` | Tooling | Rehearses installed registry package behavior | Network/npm registry access |
| `manual_systemd_reboot_smoke.sh` | Tooling | Installs Fleet systemd services in a fresh data directory and checks service persistence | Disposable-host confirmation; writes `/etc/systemd/system` and the selected data directory |
| `manual_task_recovery_smoke.py` | Tooling | Verifies Command output/result recovery after Controller restart, Agent restart, and host reboot | Requires an approved test command, root/systemd, interactive token input, and a disposable VM; reboot remains operator-controlled |
| `manual_admin_identity_smoke.py` | Tooling | Proves the fixed debug binary/source/embedded contracts/assets and rehearses first-owner cutover, local recovery, dry-run, two-epoch restore, audit rollback, offline contention and old-backup local setup. | Marked private fixture and loopback HTTP only; owns process cleanup, keeps raw credentials/output in memory and writes metadata proof. Reset locks outer/nested Controller roots before changing proof/data. Synthetic credential rows are separate from personal-login acceptance. |
| `test_manual_task_recovery_smoke.py` | Test | Checks recovery expectations including exact Controller/Agent unknown-outcome error forms, generated probe output/marker writes and quoting, loopback-only API access, and reboot state shape | Runs harmless shell probes in temporary directories with stubbed delay/sync; no Fleet service or network access |
| `npm_demo_smoke.sh` | Tooling | Verifies packed wrapper demo flow | Builds and executes temporary package |
| `npm_local_pack_smoke.sh` | Tooling | Verifies packed wrapper launcher | Builds and executes temporary package |
| `npm_platform_local_install_smoke.sh` | Tooling | Verifies optional platform package installation | Builds, packages and executes temporary install |
| `npm_publish_current_platform.sh` | Tooling | Publishes/dry-runs the current platform package | npm registry credentials and publication |
| `npm_stage_current_platform.sh` | Tooling | Stages current native platform package | Builds and writes staging artifacts |
| `release_readiness_gate.sh` | Tooling | Runs Admin compiler/API checks before local release/runtime gates and suppresses leaked smoke credentials | Executes verification commands; a failed strict gate stops later commands |
| `run_agent.sh` | Tooling | Starts local Fleet Agent development process | Executes Fleet binary |
| `run_controller.sh` | Tooling | Rebuilds embedded assets and forwards explicit Controller commands, shorthand init/admin or bare start options. | Executes the fixed debug Fleet binary; initialization preflight applies only to start. |
| `test_run_controller_script.py` | Test | Checks Controller/admin/init/help/start argument forwarding and start-only initialization preflight, including paths with spaces. | Temporary no-op Cargo and fixture argument recorder; no product binary replacement, service, credential or network access. |
| `sign_release_sums.sh` | Tooling | Signs release checksums | Reads signing material and writes signature |
| `signature_verification_smoke.sh` | Tooling | Verifies release signature workflow | Builds temporary artifacts |
| `smoke_immediate_dispatch.sh` | Tooling | Verifies immediate task dispatch | Starts local Fleet processes |
| `smoke_mvp.sh` | Tooling | Verifies MVP controller-agent workflow without printing its admin token | Starts local Fleet processes |
| `smoke_remote_tls_loopback.sh` | Tooling | Verifies TLS loopback workflow | Starts local Fleet processes |
| `storage_decision_gate.sh` | Tooling | Checks storage decision prerequisites | Reads repository state |
| `test_catalog_performance_gate.js` | Test | Verifies direct test execution, report compatibility and timing thresholds | Runs the gate with disposable build, harness and report fixtures |
| `verify_release_signature.sh` | Tooling | Verifies signed release checksums | Reads public key and artifacts |
| `verify_standalone_artifacts.sh` | Tooling | Verifies standalone release artifacts | Reads release artifacts |
| `test_fleet_load_faults.py` | Test | Checks opaque relay pause/recovery, disconnect scope, missing trigger rejection and owned shutdown. | Loopback sockets and joined threads only. |
| `test_fleet_load_fault_oracle.py` | Test | Rejects false success, unrelated failures, duplicates and incomplete output in uncertain dispatch recovery. | Pure synthetic state; no host effects. |
| `fleet_sqlite_commit_probe.py` | Tooling | Compares clean rollback/WAL FULL commit timing and reopen checks in an owned disposable fixture. | Leased private SQLite probe only; no Fleet DB, policy change or performance acceptance. |
| `fleet_load_manifest.py` | Tooling | Records official binary and public build-input provenance immediately after a documented build. | Public source hashes, Git metadata and explicit rustc only; exclusive manifest output, no credential/env discovery. |

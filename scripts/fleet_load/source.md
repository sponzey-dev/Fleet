# Load rehearsal tooling index

Owns isolated experiment inputs, numeric evidence and correctness checks. Fleet
runtime and application state remain owned by the product crates.

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `contract.py` | Tooling | Validates immutable workload profiles, evidence fingerprints and structural evidence fields. | Reads profile/report JSON without changing evidence files; no credentials or Fleet state. |
| `profiles/calibration.json` | Tooling | Defines the bounded initial real-Agent workload and safety budgets. | Declarative experiment input, not a product default or performance SLA. |
| `metrics.py` | Tooling | Aggregates monotonic client samples with explicit failure denominators and nearest-rank percentiles. | Pure numeric transformation. |
| `oracle.py` | Tooling | Cross-checks canonical targets/terminal state, marker counts and contiguous output fragments. | Pure checks of in-memory synthetic output; emits digest/count metadata only. |
| `runtime.py` | Tooling | Leases an owned private fixture and bounds child diagnostics/termination/join. | Private filesystem and invocation-owned process groups only. |
| `client.py` | Tooling | Issues bounded HTTPS requests using fixture-only in-memory personal authentication. | Loopback TLS with explicit CA; no retries, redirects or payload logging. |
| `fixture.py` | Tooling | Boots real Controller/Agent processes, personal IAM and fixture TLS/Agent identities. | Rootless private files, OpenSSL and normal product HTTPS contracts; no secret argv. |
| `workload.py` | Tooling | Runs disjoint real-Agent Command workers, stable-ID reconciliation, protected reads and canonical output/effect checks. | Loopback HTTPS and owned marker probes; finite producers and cancellation/join. |
| `observer.py` | Tooling | Samples Linux process/fixture resources and enforces immutable stop budgets. | Numeric proc/filesystem metadata only; no live SQLite reader. |
| `evidence.py` | Tooling | Fingerprints experiment/tool identity and audits pending reports and row counts after owners exit. | Numeric host metadata and read-only, offline owned databases only. |
| `owner_exec.py` | Tooling | Executes fixture children with Linux parent-death protection in a fresh process. | Child-only prctl and exec; no parent environment or host settings. |
| `probes.py` | Tooling | Accepts only versioned numeric store/journal owner observation fields. | Parses transient diagnostics in memory; rejects malformed/missing fields and never emits raw lines. |
| `baseline.py` | Tooling | Validates full cross-evidence runs and freezes/verifies complete comparable repetitions. | Reads numeric evidence and exclusively fsyncs a baseline; never chooses a numerical SLA or updates an existing baseline. |
| `profiles/representative-candidate.json` | Tooling | Defines a bounded 16-Agent/200-Job representative workload accepted by D-008. | Fixed experiment conditions; not a product SLA or supported host scale. |
| `profiles/calibration-product.json` | Tooling | Defines the Product-logging arm of the calibration overhead comparison. | Same runtime/workload and safety sampler; logging mode is explicitly different. |
| `acceptance.py` | Tooling | Enforces the user-confirmed D-008 numerical policy and exact before/after conditions. | Pure numeric comparison against the immutable reference; no automatic baseline update. |
| `profiles/accepted-D008.json` | Tooling | Pins the confirmed workload, immutable reference and numerical ceilings. | Local experiment acceptance only, not product runtime configuration or SLA. |
| `profiles/soak.json` | Tooling | Defines D-008 paced 16-Agent, 164-Job and 1202-read soak input. | Four disjoint Job workers at 15-second intervals; at least 600 seconds and unchanged resource stops. |
| `profiles/single-stream-telemetry.json` | Tooling | Defines independent single-target, 64KiB output and idle periodic telemetry checks. | Separate correctness experiment; not representative latency acceptance. |
| `faults.py` | Tooling | Interrupts or pauses opaque Agent TLS streams through an owned loopback TCP relay. | One joinable thread, at most 64 connections, 64KiB per direction; no payload inspection/persistence. |
| `profiles/fault-disconnect-one.json` | Tooling | Defines a single active Agent connection interruption. | Separate correctness/recovery experiment with normal canonical and receipt guards. |
| `profiles/fault-reconnect-all.json` | Tooling | Defines a simultaneous interruption of all 16 Agent streams. | Real Agent reconnect burst; no network/OS configuration changes. |
| `profiles/fault-pause-downstream.json` | Tooling | Defines a six-second Controller-to-Agent receive pause. | Bounds receipt delivery pressure, then checks recovery and exact effects/output. |

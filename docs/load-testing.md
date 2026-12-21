# Fleet load rehearsal

The completed D-008 experiment's [measurements and limits](load-performance.md)
and [numeric snapshot](load-performance-summary.json) accompany this procedure.

This rehearsal measures a single SQLite Controller with real Linux Agent
processes. Several Agents on one VM represent several identities and processes,
not several physical servers. Results describe the recorded environment; they
are not a supported capacity or SLA.

## Experiment contract

Use the fixed `target/fleet-load/` evidence directory and an independently owned
private `~/fleet-load/` directory on TEST_SERVER. Never reuse operational Fleet
data. Existing processes, foreign ownership, symlinks or a missing owner marker
prevent fixture creation/reset. No root, service installation, reboot, system
trust change, live Agent journal reader or SQLite tuning is required.

The initial calibration uses 4 real Agents, 12 measured Command Jobs with fanout
2 (24 Assignments), one active task per Agent, 4 KiB of synthetic output per
Assignment and 3 repetitions. Warmup is separate. The Controller, Agents and load
generator share the recorded Linux VM; observe their resource usage separately.
Use HTTPS with a fixture CA, personal administrator credentials and the normal
approval, signature, journal and receipt paths. Credentials remain in memory or
private files, never in reports, command arguments or captured output files.

Calibration safety limits are an experiment budget, not performance acceptance:
300 seconds per run, 10 seconds per request, 30 seconds per task, 60 seconds to
drain and 15 seconds for cleanup; at most 32 fixture processes, 1.5 GiB aggregate
RSS and 1 GiB fixture data, leaving at least 8 GiB free disk. Stop on sustained
aggregate CPU above 150% of one CPU for 20 consecutive 250 ms observations.
Record a stopped workload as incomplete; never lower it silently and report PASS.
Recheck available resources and existing host activity before each run.

## Measurements and truth

- Fingerprint the source and dirty diff, embedded assets, exact release binary,
  tool version, OS/kernel/CPU/memory/storage, topology, initial data, workload,
  telemetry, retention, seed, observation interval and build flags.
- Measure durations with one process's monotonic clock. Submit, approval and
  protected API request durations are client observations. Terminal observation
  includes polling delay and is not precise server dispatch latency. Preserve
  sample count, polling resolution and every failed request.
- Use nearest-rank percentiles and explicit denominators. Keep normal errors,
  expected fault rejections and incomplete observations separate. Never erase
  outliers, failed repetitions or generator failures.
- Check canonical Job/Assignment IDs and frozen targets, one marker per expected
  host effect, terminal status, contiguous output chunk indexes and exact
  synthetic byte count/digest. Inspect synthetic output in memory; reports retain
  counts/digests only. A receipt proves storage, not execution success.
- Measure process CPU/RSS, generator/observer cost, live resources and durable
  storage growth separately. Do not purge journals, inboxes, nonce or audit rows
  to conceal growth. Internal queue/worker metrics require the owning component's
  numeric observation seam, not an external connection to a locked Agent DB.

## Gates

Missing or mismatched input, fake Agent labeling, hidden errors, duplicate
effects, wrong targets, false success, output gaps, lost cleanup ownership and
unbounded waits fail validation. Baseline capture is explicit and exclusive;
verification never updates it. Different hardware, workload, instrumentation,
data or output is a different experiment, not a comparable improvement.

D-008 is confirmed in [the decision register](../.docs/decisions/decisions.md#d-008)
and pinned in `scripts/fleet_load/profiles/accepted-D008.json`. The original
reference is immutable; capture/verify validate evidence without granting performance
acceptance. Select exactly one reproducible bottleneck, retain
the security/durability contract, and compare the same workload before/after.

At exit, terminate and join owned children, revoke fixture credentials and remove
private material and staging. Preserve numeric evidence and shared caches;
never perform a global process kill, volume removal or Docker prune. Cleanup
failure prevents completion.

## Owner observations

The measured profile starts Controller and Agents with the existing
`--log-profile field-debug` bootstrap option for this finite fixture only.
`fleet::load` events contain numbers: the Controller lock helper's wait/hold
microseconds and the Agent journal worker's outstanding permits, high-water,
operation counts and queue/service microseconds. Agent report/receipt queue
counts are sampled at most once per second. No task ID, body, credential or path
is included. The Controller releases its store before calling the logger.
These are scoped observations, not every lock in the process. Worker completion
counts include repository errors and are not commit or success evidence.

The harness keeps only whitelisted numeric event fields. Missing/malformed
probes, lines above 8 KiB or more than 100,000 probe events per child prevent a
passing measured run. Ordinary diagnostics stay in bounded transient memory and
are discarded. Product logging does not emit these events. Record logging
profile and probe version in the fingerprint. Measure sampler wall/thread-CPU
cost and compare the same fixture in Product and FieldDebug when assessing
logging overhead; always retain the safety monitor. Counter overhead is present
in both arms and is not inferred to be zero.

Storage audit reads Agent journals only after every owned Fleet process has
exited. It reports counts/bytes and pending reports/executions/cleanup parents;
it never opens a live, exclusively owned journal or changes SQLite settings.

## Run and freeze a baseline

After building and verifying the official Linux Release binary, place the public
`source.json` build manifest and `scripts/` tooling in the owned test root. The
manifest contains source/build checksums and a project identity, never secrets.
Start in `~/fleet-load`. Run each index from zero through `measurement.repeats - 1`:

```sh
cd "$HOME/fleet-load"
python3 tool/fleet_load_gate.py run --root "$HOME/fleet-load" \
  --binary "$HOME/fleet-load/fleet" \
  --profile tool/fleet_load/profiles/calibration.json \
  --source source.json --run-index 0
```

Each invocation creates a new numeric `run-NNNN.json`, including failed attempts;
the index in its contents identifies the repetition. Use the explicit successful
files from the same profile/source/build/tool/environment:

```sh
python3 tool/fleet_load_gate.py capture \
  --profile tool/fleet_load/profiles/calibration.json \
  --binary "$HOME/fleet-load/fleet" --source source.json \
  --baseline calibration-baseline.json --runs run-0001.json run-0002.json run-0003.json
python3 tool/fleet_load_gate.py verify \
  --profile tool/fleet_load/profiles/calibration.json \
  --baseline calibration-baseline.json
```

The example run filenames are placeholders for the actual reported files.
Capture refuses existing output and missing/duplicate/incomparable repetitions.
Verify reads without rewriting. Evidence validity remains separate from D-008
numerical acceptance. Failed trials are retained beside the chosen baseline.

Schema-1 baseline bundles retain their historical `pending-D-008` evidence label.
The confirmed policy and a separate `compare` verdict determine numerical
acceptance; capturing or verifying a bundle alone does not grant it.

Safety monitoring also covers bootstrap and warmup. Requests/Agent creation stop
when the shared cancellation/deadline budget is reached. Probe Commands and
runtime children use Linux parent-death protection, so killing the generator
cannot leave its children running. Private material left by an unhandled crash
is preserved and refused on the next run; it is never automatically reset.

Resource ceilings are sampled safety checks, not kernel/cgroup-enforced limits.
CPU retains observed child usage once after exit and distinguishes PID reuse,
with bounded memory for live identities. Very short children entirely between
samples and transient RSS peaks may be missed; report the sampling resolution.
FieldDebug receipt drain waits for two subsequent owner observations with empty
report/acknowledgement queues, then the authoritative offline journal audit must
still prove zero pending reports/executions. It never connects to a live journal.

The initial generator is closed loop: each worker owns a disjoint group of
`fanout` Agents and starts its next Job only after validating the previous one.
Its maximum concurrent Jobs are `floor(agents / fanout)`. Protected read workers
issue the configured finite number of reads as quickly as responses permit;
they are a recorded burst, not a promised fixed request rate. Terminal polling
and output-page reads continue with the Jobs. Do not compare these conditions to
a paced/open-loop or continuous-read workload without a different profile.

## Confirmed pacing and transport faults

`soak.json` uses 16 real Agent processes on the same 2-vCPU/~4GB Linux VM.
Four disjoint workers each submit 41 Jobs at 15-second intervals (164 Jobs,
656 Assignments). Two read workers each make 601 calls with a one-second pause
between responses. The measured workload must last at least 600 seconds. A missed
Job slot beyond the profile polling tolerance fails rather than catching up in
a burst or silently dropping work. Only clean initial data is supported; an
`aged` label is rejected rather than pretending a dataset was prepared.

Fault profiles use an owned loopback TCP relay only for Agent connections. TLS
CA and hostname verification remain active end to end; payloads are not decoded
or retained. One thread owns at most 64 connections and 64KiB per direction,
and is canceled/joined at exit. Faults trigger after a measured Command's marker
appears, excluding warmup. Separate profiles drop one stream, drop all 16 streams,
or pause Controller-to-Agent reception for six seconds. Normal admin API traffic
continues directly over HTTPS. Numeric trigger/end/reconnect/buffer evidence is
required, followed by online sessions, subsequent Jobs and receipt drain.

Dropping a stream may lose a dispatched task before Agent admission. The existing
product contract does not resend an uncertain task automatically. The disconnect
profiles therefore observe for 390 seconds per Job, covering the product's
30-second execution timeout, 300-second G2 grace and recovery polling. A terminal
`failed/execution_outcome_unknown` is an explicit expected fault disposition,
never success. Its host effect must be at most one and any received output a
contiguous exact synthetic prefix. Known successes still require one effect and
complete output. Other failures, duplicate effects, changed terminal states,
HTTP errors and undrained reports fail. Expected unknown Jobs are counted apart
from normal errors; the normal representative/soak error ceiling remains zero.
The pause profile keeps the stream open and requires all Jobs to succeed.

The comparator requires identical before/after tool, environment, workload and
metrics fingerprints and different product source/binary hashes. It applies the
stricter of the original D-008 reference and fresh paired-before ceilings. It
never rewrites or relaxes the reference.

## Public build manifest

Build the official target output first using the same locked Cargo flags and
compiler for both arms. Record its inputs immediately after building with
`scripts/fleet_load_manifest.py --binary <official-target-path> --rustc <actual-rustc>
--build-command '<JSON argv array>' --output <new-source-manifest>`. The build
command is metadata, never evaluated by a shell. The manifest captures public
Cargo/crate/Web Admin/embedded API inputs, compiler, Git revision/diff digest and
actual executable hash. It deliberately excludes `.env` and credential discovery.
It is a provenance record, not independent proof that an arbitrary binary came
from the supplied source. Keep each arm's manifest with the frozen evidence.

For commit-I/O diagnosis only, `fleet_sqlite_commit_probe.py --root <owned-root>
--source <source-manifest> --result <new-result>` leases the same idle fixture
root and opens only its own disposable database. Three alternating rollback/WAL
repetitions each make 100 single-row 4KiB FULL commits and verify reopening. It
does not open Fleet data, change product settings or replace D-008 acceptance.
Never run this disk probe concurrently with measured load.

#!/usr/bin/env node
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");

const root = join(__dirname, "..");
const gate = join(root, "scripts", "catalog_performance_gate.sh");
const temp = mkdtempSync(join(tmpdir(), "fleet-catalog-performance-"));
const runner = { label: "ubuntu-22.04", image_os: "ubuntu22", image_version: "20260830.1" };

function report(medianMs) {
  return {
    schema_version: 2,
    runner,
    rustc_version: "rustc 1.94.0",
    samples_ms: [medianMs, medianMs, medianMs, medianMs, medianMs, medianMs, medianMs],
    median_ms: medianMs,
  };
}

function write(name, payload) {
  const path = join(temp, name);
  writeFileSync(path, `${JSON.stringify(payload)}\n`);
  return path;
}

function run(args, env = process.env) {
  return execFileSync("sh", [gate, ...args], {
    cwd: root,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

try {
  const executable = join(temp, "test binary");
  const calls = join(temp, "calls");
  const testName = "catalog_application_tests::one_thousand_document_sync_keeps_ready_and_checksum_reuse_paths_deterministic";
  const env = { ...process.env, PATH: temp + ":" + process.env.PATH, CALLS: calls, PASSED: "1" };
  const artifact = { reason: "compiler-artifact", target: { name: "fleet_application" }, profile: { test: true }, executable };
  writeFileSync(join(temp, "cargo"), `#!/bin/sh
set -eu
echo cargo >> "$CALLS"
case " $* " in *" --no-run "*) ;; *) exit 41 ;; esac
printf '%s\\n' '${JSON.stringify({ ...artifact, target: { name: "dependency" } })}' '${JSON.stringify(artifact)}'
`, { mode: 0o700 });
  writeFileSync(executable, `#!/bin/sh
set -eu
test "$*" = "--exact ${testName}"
echo test >> "$CALLS"
echo "test result: ok. $PASSED passed; 0 failed; 0 ignored; 0 measured; 227 filtered out"
`, { mode: 0o700 });
  const output = join(temp, "recorded.json");
  const record = ["record", "--runner-label", "ubuntu-22.04", "--report", output];
  run(record, env);
  assert.deepEqual(readFileSync(calls, "utf8").trim().split("\n"), ["cargo", ...Array(8).fill("test")]);
  const recorded = JSON.parse(readFileSync(output, "utf8"));
  assert.equal(recorded.samples_ms.length, 7);
  assert.equal(recorded.schema_version, 2);
  assert.throws(() => run(record, { ...env, PASSED: "0" }), /exactly one/);

  const baseline = write("baseline.json", report(100));
  const passing = write("passing.json", report(150));
  assert.match(run(["verify", "--baseline", baseline, "--report", passing]), /gate ok/);
  const legacy = write("legacy.json", { ...report(100), schema_version: 1 });
  assert.throws(() => run(["verify", "--baseline", legacy, "--report", passing]), /schema_version/);
  const otherRust = write("other-rust.json", { ...report(100), rustc_version: "rustc 1.95.0" });
  assert.throws(() => run(["verify", "--baseline", baseline, "--report", otherRust]), /rustc version differs/);

  const slower = write("slower.json", report(151));
  assert.throws(() => run(["verify", "--baseline", baseline, "--report", slower]), /regression/);

  const changedRunner = write("changed-runner.json", {
    ...report(100),
    runner: { ...runner, image_version: "20260831.1" },
  });
  assert.throws(
    () => run(["verify", "--baseline", baseline, "--report", changedRunner]),
    /runner metadata differs/,
  );
  assert.throws(
    () => run(["verify", "--baseline", join(temp, "missing.json"), "--report", passing]),
    /cannot read catalog performance baseline/,
  );
  process.stdout.write("catalog performance gate tests: PASS\n");
} finally {
  rmSync(temp, { recursive: true, force: true });
}

"""Private fixture lease and bounded child owners for rootless rehearsals.

Only paths created by this invocation are removed. A leftover private tree is
preserved and rejected; a prior crash is never silently reset.
"""
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from .contract import ContractError, canonical, require
from .probes import parse_probe


def private_write(path, body):
    """Create one non-overwriting private file without following a symlink."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(str(path), flags, 0o600), 'wb') as stream:
        stream.write(body.encode() if isinstance(body, str) else body)


class OwnedFixture:
    def __init__(self, root, project_sha256=None):
        self.project_sha256 = project_sha256
        self.root = Path(root).absolute()
        self.private = self.root / 'private'
        self.lease = None
        self.created_private = False

    def __enter__(self):
        expected = dict(schema=1, purpose='fleet-load', uid=os.getuid())
        if self.project_sha256 is not None:
            require(isinstance(self.project_sha256, str) and len(self.project_sha256) == 64 and
                    all(c in '0123456789abcdef' for c in self.project_sha256), 'project_identity_invalid')
            expected['project_sha256'] = self.project_sha256
        if not self.root.exists() and not self.root.is_symlink():
            self.root.mkdir(mode=0o700)
            private_write(self.root / 'owner.json', canonical(expected))
        s = self.root.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and
                stat.S_IMODE(s.st_mode) == 0o700, 'fixture_owner_mismatch')
        try:
            fd = os.open(str(self.root / 'owner.json'), os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'r') as stream:
                meta = os.fstat(stream.fileno())
                require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and
                        not stat.S_IMODE(meta.st_mode) & 0o077, 'owner_file_unsafe')
                actual = json.load(stream)
            require(all(actual.get(k) == v for k, v in expected.items()), 'fixture_owner_mismatch')
        except (OSError, ValueError):
            raise ContractError('fixture_owner_missing_or_invalid') from None
        try:
            self.lease = os.open(str(self.root / 'lease'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            meta = os.fstat(self.lease)
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and
                    not stat.S_IMODE(meta.st_mode) & 0o077, 'lease_file_unsafe')
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(not self.private.exists() and not self.private.is_symlink(), 'unclaimed_private_fixture')
            self.private.mkdir(mode=0o700)
            self.created_private = True
            return self
        except (OSError, ContractError):
            if self.lease is not None:
                os.close(self.lease)
                self.lease = None
            raise ContractError('fixture_busy_or_unclaimed') from None

    def __exit__(self, kind, value, traceback):
        try:
            if self.created_private:
                require(not self.private.is_symlink() and self.private.stat().st_uid == os.getuid(),
                        'cleanup_owner_mismatch')
                shutil.rmtree(self.private)
                self.created_private = False
        finally:
            if self.lease is not None:
                os.close(self.lease)
                self.lease = None


class Processes:
    """Own Popen children, bounded diagnostic buffers and drain-thread joins."""
    def __init__(self, cleanup_seconds):
        self.cleanup_seconds = cleanup_seconds
        self.entries = []
        self.cleaned = False

    def __enter__(self):
        return self

    def start(self, args, role, cwd=None):
        require(role in ('controller', 'agent', 'probe'), 'process_role_invalid')
        command = [sys.executable, str(Path(__file__).with_name('owner_exec.py'))] + list(args)
        process = subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        entry = dict(process=process, role=role, tail=bytearray(), output_bytes=0, probes=[], probe_failure=None)
        observation_start = time.monotonic()
        self.entries.append(entry)

        def drain():
            pending = bytearray()
            try:
                while True:
                    data = process.stdout.read1(4096)
                    if not data:
                        break
                    entry['output_bytes'] += len(data)
                    entry['tail'].extend(data)
                    del entry['tail'][:-65536]
                    pending.extend(data)
                    while b'\n' in pending:
                        line, _, remaining = pending.partition(b'\n')
                        pending = bytearray(remaining)
                        if len(line) > 8192:
                            entry['probe_failure'] = 'diagnostic_line_budget'
                            continue
                        try:
                            probe = parse_probe(line.decode('utf-8', 'replace'))
                            if probe is not None:
                                if len(entry['probes']) >= 100000:
                                    entry['probe_failure'] = 'owner_probe_sample_budget'
                                else:
                                    probe['observed_elapsed_seconds'] = time.monotonic() - observation_start
                                    entry['probes'].append(probe)
                        except ContractError as error:
                            entry['probe_failure'] = str(error)
                    if len(pending) > 8192:
                        entry['probe_failure'] = 'diagnostic_line_budget'
                        pending.clear()
            finally:
                process.stdout.close()
        thread = threading.Thread(target=drain, name='fleet-load-child-output', daemon=False)
        entry['thread'] = thread
        thread.start()
        return process

    def close(self):
        end = time.monotonic() + self.cleanup_seconds
        for entry in self.entries:
            p = entry['process']
            if p.returncode is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        grace = min(time.monotonic() + 2, end)
        for entry in self.entries:
            p = entry['process']
            try:
                p.wait(timeout=max(.01, grace - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        for entry in self.entries:
            p = entry['process']
            # Signal only while the direct child remains unreaped, so its
            # freshly allocated group ID cannot have been reused. Fixture task
            # probes additionally set Linux parent-death SIGKILL themselves.
            if p.returncode is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                p.wait(timeout=max(.01, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise ContractError('owned_child_cleanup_deadline') from None
            entry['thread'].join(timeout=max(.01, end - time.monotonic()))
            require(not entry['thread'].is_alive(), 'output_drain_cleanup_deadline')
            entry['tail'].clear()
        self.cleaned = True

    def __exit__(self, kind, value, traceback):
        self.close()


def run_cli(binary, args, password=None):
    """Small bootstrap invocation; diagnostics/credentials never escape memory."""
    try:
        result = subprocess.run([str(binary)] + args, input=password, capture_output=True,
                                timeout=35, check=False)
    except subprocess.TimeoutExpired:
        raise ContractError('bootstrap_deadline') from None
    require(result.returncode == 0 and len(result.stdout) + len(result.stderr) <= 262144,
            'bootstrap_failed')
    return result.stdout

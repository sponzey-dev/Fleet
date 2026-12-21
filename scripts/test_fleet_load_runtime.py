"""Owned fixtures fail closed and reap their own children on every exit."""
import json
import os
from pathlib import Path
import subprocess
import select
import signal
import time
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.contract import ContractError
from fleet_load.runtime import OwnedFixture, Processes
from fleet_load.fixture import FleetFixture
from fleet_load.contract import Profile
from types import SimpleNamespace
from unittest.mock import patch
import threading


class OwnershipTests(unittest.TestCase):
    def test_foreign_root_symlink_and_concurrent_owner_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'load'
            root.mkdir(mode=0o700)
            with self.assertRaises(ContractError):
                with OwnedFixture(root):
                    pass
            root.rmdir()
            with OwnedFixture(root):
                with self.assertRaises(ContractError):
                    with OwnedFixture(root):
                        pass
            root.rename(Path(temp) / 'actual')
            root.symlink_to(Path(temp) / 'actual')
            with self.assertRaises(ContractError):
                with OwnedFixture(root):
                    pass

    def test_exception_cleans_private_material_and_owned_process_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'load'
            unrelated = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'])
            child = None
            try:
                with self.assertRaisesRegex(RuntimeError, 'synthetic'):
                    with OwnedFixture(root) as fixture, Processes(3) as processes:
                        (fixture.private / 'secret').write_text('synthetic-canary')
                        child = processes.start([sys.executable, '-c', 'import time;time.sleep(30)'], 'agent')
                        raise RuntimeError('synthetic')
                self.assertIsNotNone(child.poll())
                self.assertIsNone(unrelated.poll())
                self.assertFalse((root / 'private').exists())
                self.assertTrue((root / 'owner.json').exists())
                with OwnedFixture(root):
                    pass
            finally:
                unrelated.terminate()
                unrelated.wait(timeout=3)

    def test_child_launch_uses_owned_parent_death_wrapper(self):
        with Processes(3) as processes:
            child = processes.start([sys.executable, '-c', 'import time;time.sleep(30)'], 'probe')
            self.assertTrue(any(str(arg).endswith('/owner_exec.py') for arg in child.args))

    @unittest.skipUnless(sys.platform == 'linux', 'Linux parent-death signal contract')
    def test_generator_sigkill_cannot_leave_its_child_running(self):
        script_root = str(Path(__file__).parent.resolve())
        code = ("import sys,time;sys.path.insert(0," + repr(script_root) + ");"
                "from fleet_load.runtime import Processes;"
                "p=Processes(3);c=p.start([sys.executable,'-c',"
                "\"import time;print('ready',flush=True);time.sleep(30)\"],'probe');"
                "end=time.monotonic()+3;"
                "\nwhile not p.entries[0]['tail'] and time.monotonic()<end:time.sleep(.01)"
                "\nprint(c.pid,flush=True);time.sleep(30)")
        parent = subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, start_new_session=True, text=True)
        descriptor = None
        try:
            ready, _, _ = select.select([parent.stdout], [], [], 5)
            self.assertTrue(ready)
            child_pid = int(parent.stdout.readline().strip())
            descriptor = os.pidfd_open(child_pid)
            parent.kill()
            parent.wait(timeout=3)
            exited, _, _ = select.select([descriptor], [], [], 3)
            self.assertTrue(exited, 'generator died but its owned child survived')
        finally:
            if descriptor is not None:
                try:
                    signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(descriptor)
            if parent.poll() is None:
                parent.kill()
            parent.wait(timeout=3)
            parent.stdout.close()

    def test_fixture_project_identity_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'load'
            with OwnedFixture(root, project_sha256='a' * 64):
                pass
            with self.assertRaises(ContractError):
                with OwnedFixture(root, project_sha256='b' * 64):
                    pass
            self.assertEqual(json.loads((root / 'owner.json').read_text())['project_sha256'], 'a' * 64)

    def test_canceled_or_expired_bootstrap_starts_no_crypto_or_process(self):
        spec = Profile.load(Path(__file__).parent / 'fleet_load/profiles/calibration.json').to_dict()
        for canceled, deadline in ((True, time.monotonic()+10), (False, time.monotonic()-1)):
            event = threading.Event()
            if canceled:event.set()
            with tempfile.TemporaryDirectory() as temp, patch('fleet_load.fixture.openssl') as crypto:
                fleet = FleetFixture(SimpleNamespace(private=Path(temp)), Processes(3), Path(sys.executable),
                                     spec, [], stop=event, deadline=deadline)
                with self.assertRaises(ContractError):fleet.start()
                crypto.assert_not_called()
                self.assertEqual(list(Path(temp).iterdir()), [])

    def test_unclaimed_private_directory_is_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'load'
            with OwnedFixture(root):
                pass
            (root / 'private').mkdir(mode=0o700)
            (root / 'private' / 'keep').write_text('preserve')
            with self.assertRaises(ContractError):
                with OwnedFixture(root):
                    pass
            self.assertEqual((root / 'private' / 'keep').read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main()

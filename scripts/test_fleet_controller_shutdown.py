"""Real Unix CLI shutdown must release the store for the existing offline backup.

Set FLEET_TEST_BIN at test bootstrap to the current official native binary.
All identities/archives are disposable; CLI diagnostics and key material stay
private and are never emitted. The owned child is always reaped within a bound.
"""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import urlopen
sys.path.insert(0,str(Path(__file__).parent))
from fleet_load.runtime import run_cli

BINARY=os.environ.get('FLEET_TEST_BIN')


@unittest.skipUnless(BINARY and os.name=='posix','explicit native fixture binary and Unix required')
class ControllerShutdownTests(unittest.TestCase):
    def test_sigterm_releases_the_store_and_preserves_quiescent_backup(self):
        binary=Path(BINARY).resolve()
        self.assertTrue(binary.is_file())
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);data=root/'data'
            run_cli(binary,['controller','init','--data-dir',str(data)])
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
            origin='http://127.0.0.1:'+str(port)
            child=subprocess.Popen([str(binary),'controller','start','--host','127.0.0.1','--port',str(port),
                                    '--data-dir',str(data),'--external-url',origin],stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,start_new_session=True)
            try:
                deadline=time.monotonic()+15;ready=False
                while time.monotonic()<deadline and child.poll() is None:
                    try:
                        with urlopen(origin+'/healthz',timeout=1) as response:ready=response.status==200
                        if ready:break
                    except OSError:time.sleep(.05)
                self.assertTrue(ready,'controller ready deadline')
                child.send_signal(signal.SIGTERM)
                self.assertEqual(child.wait(timeout=15),0,'planned SIGTERM must complete the library shutdown path')
                database=data/'controller/fleet.db'
                for suffix in ('-wal','-shm','-journal'):
                    self.assertFalse(Path(str(database)+suffix).exists(),'stopped store left a sidecar')
                run_cli(binary,['controller','backup','--data-dir',str(data),'--output',str(root/'backup.json')])
                self.assertTrue((root/'backup.json').is_file())
            finally:
                if child.poll() is None:child.kill()
                child.wait(timeout=5)


if __name__=='__main__':unittest.main()

"""The fault fixture preserves opaque transport and has bounded ownership."""
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.faults import Relay


class RelayTests(unittest.TestCase):
    def test_opaque_pause_recovery_and_owned_shutdown(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(2)
        failures = []
        def echo():
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    while True:
                        body = peer.recv(65536)
                        if not body: break
                        peer.sendall(body)
            except Exception as error: failures.append(type(error).__name__)
        worker = threading.Thread(target=echo); worker.start()
        ready = threading.Event()
        relay = Relay(listener.getsockname()[1], 'pause-downstream', .2, lambda: ready.is_set()).start()
        try:
            with socket.create_connection(('127.0.0.1', relay.port), timeout=2) as peer:
                peer.sendall(b'opaque\x00\xff'); self.assertEqual(peer.recv(100), b'opaque\x00\xff')
                relay.arm(); ready.set()
                end = time.monotonic()+1
                while not relay.snapshot()['triggered'] and time.monotonic()<end: time.sleep(.01)
                self.assertTrue(relay.snapshot()['triggered'])
                peer.sendall(b'x'*65536); peer.settimeout(.05)
                with self.assertRaises(socket.timeout): peer.recv(1)
                peer.settimeout(2); body=b''
                while len(body)<65536: body+=peer.recv(65536)
                self.assertEqual(body,b'x'*65536)
            relay.finish(2)
            result=relay.snapshot()
            self.assertTrue(result['ended']); self.assertLessEqual(result['peak_buffer_bytes'],65536)
        finally:
            relay.close(); listener.close(); worker.join(3)
        self.assertFalse(relay.thread.is_alive()); self.assertFalse(worker.is_alive())
        self.assertFalse(failures)

    def test_untriggered_fault_cannot_claim_completion(self):
        relay=Relay(1,'disconnect-one',.1,lambda:False).start()
        try:
            relay.arm()
            with self.assertRaisesRegex(ValueError,'not_triggered'):relay.finish(.05)
        finally:relay.close()
        self.assertFalse(relay.thread.is_alive())

    def test_disconnect_scope_is_one_or_all_and_listener_survives(self):
        for kind, count in (('disconnect-one',1),('reconnect-all',2)):
            with self.subTest(kind=kind), socket.socket() as upstream:
                upstream.bind(('127.0.0.1',0)); upstream.listen(8)
                relay=Relay(upstream.getsockname()[1],kind,.1,lambda:True).start()
                clients=[]
                try:
                    for _ in range(2):clients.append(socket.create_connection(('127.0.0.1',relay.port),timeout=1))
                    end=time.monotonic()+1
                    while relay.snapshot()['connections_accepted']<2 and time.monotonic()<end:time.sleep(.01)
                    relay.arm();relay.finish(1)
                    self.assertEqual(relay.snapshot()['dropped_connections'],count)
                    clients.append(socket.create_connection(('127.0.0.1',relay.port),timeout=1))
                    end=time.monotonic()+1
                    while relay.snapshot()['connections_accepted']<3 and time.monotonic()<end:time.sleep(.01)
                    self.assertEqual(relay.snapshot()['connections_accepted'],3)
                finally:
                    for client in clients:client.close()
                    relay.close()


if __name__=='__main__':unittest.main()

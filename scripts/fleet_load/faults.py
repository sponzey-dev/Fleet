"""Owned loopback TCP fault relay; TLS remains opaque and CA-verified by Fleet.

One joinable thread owns at most 64 connections and 64KiB per direction. Payload
buffers are transient, never inspected or emitted. Only numeric counts survive.
"""
import select
import socket
import threading
import time
from .contract import ContractError, require


class Relay:
    def __init__(self, upstream_port, kind, seconds, trigger):
        require(kind in ('disconnect-one', 'reconnect-all', 'pause-downstream'), 'relay_fault_unknown')
        require(0 < seconds <= 10 and 0 < upstream_port < 65536, 'relay_input_invalid')
        self.upstream_port, self.kind, self.seconds, self.trigger = upstream_port, kind, seconds, trigger
        self.stop, self.armed, self.done = threading.Event(), threading.Event(), threading.Event()
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0)); self.listener.listen(64)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._run, name='fleet-load-relay', daemon=False)
        self.failure = None
        self.values = dict(triggered=False, ended=False, connections_accepted=0,
                           dropped_connections=0, peak_buffer_bytes=0, paused_seconds=0.0)

    def start(self):
        self.thread.start()
        return self

    def arm(self):
        self.armed.set()

    def snapshot(self):
        return dict(self.values, failure=self.failure)

    def finish(self, timeout):
        require(self.done.wait(timeout), 'relay_fault_not_triggered_or_finished')
        require(self.failure is None and self.values['triggered'] and self.values['ended'], 'relay_fault_failed')

    def close(self):
        self.stop.set()
        if self.thread.ident is not None:
            self.thread.join(2)
            require(not self.thread.is_alive(), 'relay_join_deadline')
        else:
            self.listener.close()

    def _run(self):
        pairs = []
        until = None
        def drop(pair):
            if pair in pairs: pairs.remove(pair)
            for sock in pair['sockets']: sock.close()
            pair['buffers'].clear()
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                if self.armed.is_set() and not self.values['triggered'] and pairs and self.trigger():
                    self.values['triggered'] = True
                    until = now + self.seconds
                    if self.kind != 'pause-downstream':
                        victims = pairs[:1] if self.kind == 'disconnect-one' else list(pairs)
                        self.values['dropped_connections'] = len(victims)
                        for pair in victims: drop(pair)
                if until is not None and now >= until and not self.values['ended']:
                    if self.kind == 'pause-downstream': self.values['paused_seconds'] = now-(until-self.seconds)
                    self.values['ended'] = True
                    self.done.set()
                paused = until is not None and now < until and self.kind == 'pause-downstream'
                reads = [self.listener] if len(pairs) < 64 else []
                writes = []
                for pair in pairs:
                    for direction, sock in enumerate(pair['sockets']):
                        if not (paused and direction == 1) and len(pair['buffers'][direction]) < 65536:
                            reads.append(sock)
                        if pair['buffers'][1-direction] and not (paused and direction == 0):
                            writes.append(sock)
                readable, writable, _ = select.select(reads, writes, [], .02)
                if self.listener in readable:
                    client, _ = self.listener.accept()
                    try:
                        upstream = socket.create_connection(('127.0.0.1', self.upstream_port), timeout=.1)
                    except OSError:
                        client.close()
                        raise ContractError('relay_upstream_connect_failed') from None
                    client.setblocking(False); upstream.setblocking(False)
                    pairs.append(dict(sockets=(client, upstream), buffers=[bytearray(), bytearray()]))
                    self.values['connections_accepted'] += 1
                for pair in list(pairs):
                    try:
                        for direction, sock in enumerate(pair['sockets']):
                            if sock in readable:
                                body = sock.recv(65536-len(pair['buffers'][direction]))
                                if not body:
                                    drop(pair); break
                                pair['buffers'][direction].extend(body)
                                self.values['peak_buffer_bytes'] = max(self.values['peak_buffer_bytes'],len(pair['buffers'][direction]))
                            if sock in writable:
                                buffer = pair['buffers'][1-direction]
                                count = sock.send(buffer)
                                del buffer[:count]
                    except (ConnectionError, OSError):
                        # A peer disconnect is the subject of this fixture. Fleet's
                        # canonical/marker/output/receipt oracle still decides PASS.
                        drop(pair)
        except Exception as error:
            self.failure = str(error) if isinstance(error, ContractError) else type(error).__name__
            self.done.set()
        finally:
            for pair in list(pairs): drop(pair)
            self.listener.close()

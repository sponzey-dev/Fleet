"""Real release Controller/Agent bootstrap using ordinary HTTPS/IAM contracts.

Enrollment secrets stay in request bodies. OpenSSL prepares fixture-only Ed25519
identity files, then unmodified fleet Agent processes prove and use the identity.
"""
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
from .client import Client
from .contract import ContractError, require
from .runtime import private_write, run_cli
from .faults import Relay


def openssl(args, body=None):
    try:
        result = subprocess.run(['/usr/bin/openssl'] + args, input=body, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        raise ContractError('fixture_crypto_failed') from None
    require(result.returncode == 0 and len(result.stdout) + len(result.stderr) < 65536, 'fixture_crypto_failed')
    return result.stdout


class FleetFixture:
    def __init__(self, fixture, processes, binary, spec, samples, stop, deadline):
        self.stop = stop
        self.deadline = deadline
        self.root = fixture.private
        self.processes = processes
        self.binary = Path(binary).resolve()
        self.spec = spec
        self.samples = samples
        self.client = None
        self.clients = []
        self.agents = {}
        self.last_inventory = []
        self.relay = None
        self.fault_prefix = None
        self.failure_jobs = []

    def fault_ready(self):
        return self.fault_prefix is not None and any(
            any((value['directory'] / 'markers').glob(self.fault_prefix + '*'))
            for value in self.agents.values())

    def arm_fault(self, run_index):
        if self.relay:
            self.fault_prefix = f'load-{self.spec["measurement"]["seed"]}-{run_index}-'
            self.relay.arm()

    def finish_fault(self):
        if not self.relay:
            return None
        self.relay.finish(self.spec['measurement']['fault_seconds'] + 5)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            self.check_budget()
            inventory = self.client.request('GET', '/api/agents', observe=False)
            if (isinstance(inventory, list) and len(inventory) == len(self.agents)
                    and all(value.get('connected') for value in inventory)):
                return self.relay.snapshot()
            self.stop.wait(.1)
        raise ContractError('fault_sessions_not_recovered')

    def check_budget(self):
        require(not self.stop.is_set() and time.monotonic() < self.deadline, 'bootstrap_stopped_or_expired')

    def start(self):
        self.check_budget()
        ca = self.root / 'ca.pem'
        ca_key = self.root / 'ca.key'
        cert = self.root / 'server.pem'
        key = self.root / 'server.key'
        csr = self.root / 'server.csr'
        extensions = self.root / 'server.ext'
        private_write(extensions, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
        openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                 '-subj', '/CN=Fleet load fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE',
                 '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', str(ca_key), '-out', str(ca)])
        openssl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
                 '-keyout', str(key), '-out', str(csr)])
        openssl(['x509', '-req', '-in', str(csr), '-CA', str(ca), '-CAkey', str(ca_key),
                 '-CAcreateserial', '-days', '2', '-sha256', '-extfile', str(extensions), '-out', str(cert)])
        for path in (ca, ca_key, cert, key, csr, extensions, self.root / 'ca.srl'):
            path.chmod(0o600)
        self.check_budget()
        self.ca = ca
        data = self.root / 'controller'
        data.mkdir(mode=0o700)
        run_cli(self.binary, ['controller', 'init', '--data-dir', str(data)])
        password = 'Load-' + secrets.token_urlsafe(32)
        run_cli(self.binary, ['controller', 'admin', 'init-owner', '--data-dir', str(data),
                              '--username', 'load-owner', '--password-stdin'], (password + '\n').encode())
        self.check_budget()
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        self.origin = 'https://localhost:' + str(port)
        agent_origin = self.origin
        if self.spec['measurement']['fault'] != 'none':
            self.relay = Relay(port, self.spec['measurement']['fault'],
                               self.spec['measurement']['fault_seconds'], self.fault_ready).start()
            agent_origin = 'https://localhost:' + str(self.relay.port)
        controller = self.processes.start([str(self.binary), '--log-profile', self.spec['measurement']['log_profile'], 'controller', 'start', '--host', '127.0.0.1',
                                           '--port', str(port), '--external-url', self.origin,
                                           '--tls-cert', str(cert), '--tls-key', str(key), '--data-dir', str(data)],
                                          'controller', self.root)
        client = Client(self.origin, ca, self.spec['limits']['request_seconds'], self.samples)
        self.client = client
        self.clients.append(client)
        end = time.monotonic() + 10
        while time.monotonic() < end and controller.poll() is None:
            self.check_budget()
            try:
                if client.request('GET', '/healthz', observe=False).get('status') == 'ok':
                    break
            except ContractError:
                time.sleep(.05)
        else:
            raise ContractError('controller_ready_deadline')
        client.login('load-owner', password)
        password = None
        for index in range(self.spec['workload']['agents']):
            self.check_budget()
            name = 'load-' + str(index).zfill(4)
            agent_id = 'agent-' + name
            directory = self.root / name
            directory.mkdir(mode=0o700)
            agent_dir = directory / 'agent'
            agent_dir.mkdir(mode=0o700)
            (directory / 'markers').mkdir(mode=0o700)
            seed = secrets.token_bytes(32)
            der = bytes.fromhex('302e020100300506032b657004220420') + seed
            public_der = openssl(['pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'], der)
            require(public_der.startswith(bytes.fromhex('302a300506032b6570032100')) and
                    len(public_der) == 44, 'fixture_public_key_invalid')
            public = public_der[-32:]
            fingerprint = hashlib.sha256(public).hexdigest()
            token = client.request('POST', '/api/enrollment-tokens',
                                   dict(labels='role=load', max_uses=1, expires_in_seconds=300),
                                   expected=(201,), observe=False)['token']
            enrolled = client.request('POST', '/api/agents/enroll', dict(token=token, agent_id=agent_id,
                                      name=name, public_key=public.hex(), fingerprint=fingerprint,
                                      labels=[dict(key='role', value='load')]), expected=(201,), observe=False)
            token = None
            private_write(agent_dir / 'agent_private.key', seed.hex() + '\n')
            seed = der = None
            private_write(agent_dir / 'agent.conf',
                          f'url={agent_origin}\ntls_ca_cert={ca}\nagent_id={agent_id}\nname={name}\nlabels=role=load\n'
                          f'fingerprint={fingerprint}\ncontroller_fingerprint={enrolled["controller_fingerprint"]}\n')
            interval = str(self.spec['workload']['telemetry_seconds'])
            process = self.processes.start([str(self.binary), '--log-profile', self.spec['measurement']['log_profile'], 'agent', 'start', '--data-dir', str(directory),
                                            '--heartbeat-interval-seconds', interval,
                                            '--facts-interval-seconds', interval,
                                            '--metrics-interval-seconds', interval,
                                            '--log-upload-interval-seconds', interval], 'agent', directory)
            self.agents[agent_id] = dict(directory=directory, process=process)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            self.check_budget()
            agents = client.request('GET', '/api/agents', observe=False)
            if isinstance(agents, dict):
                agents = agents.get('agents', agents.get('items', []))
            self.last_inventory = [dict(id=a.get('id'), status=a.get('status'), connected=a.get('connected')) for a in agents]
            online = {a.get('id') for a in agents if a.get('status') == 'online'}
            if set(self.agents) <= online:
                return self
            require(all(a['process'].poll() is None for a in self.agents.values()), 'agent_exited_during_setup')
            time.sleep(.1)
        raise ContractError('agents_ready_deadline')

    def drain(self):
        """Await owner-observed receipt queues; offline audit remains authoritative."""
        start = time.monotonic()
        end = start + self.spec['limits']['drain_seconds']
        if self.spec['measurement']['log_profile'] == 'product':
            self.stop.wait(min(1, self.spec['limits']['drain_seconds']))
            return dict(seconds=time.monotonic()-start, owner_observed=False)
        entries = [e for e in self.processes.entries if e['role'] == 'agent']
        offsets = [len(e['probes']) for e in entries]
        while time.monotonic() < end and not self.stop.is_set():
            if all(len(e['probes']) >= offset+2 and
                   e['probes'][-1].get('pending_reports') == 0 and
                   e['probes'][-1].get('pending_acknowledgements') == 0
                   for e, offset in zip(entries, offsets)):
                return dict(seconds=time.monotonic()-start, owner_observed=True)
            self.stop.wait(.05)
        raise ContractError('receipt_owner_drain_deadline')

    def diagnostics(self):
        categories = ('certificate', 'tls', 'fingerprint', 'permission', 'private',
                      'session failed', 'connection', 'http error', 'invalid', 'rejected',
                      'unknown', 'not found', 'unsupported')
        return dict(inventory=self.last_inventory,
                    processes=[dict(role=e['role'], exit_code=e['process'].poll(),
                                    diagnostic_bytes=e['output_bytes'],
                                    classes=[c for c in categories if c.encode() in bytes(e['tail']).lower()])
                               for e in self.processes.entries])

    def close(self):
        try:
            if self.client:
                if self.client.token:
                    self.client.request('DELETE', '/api/auth/tokens/' + self.client.token_id,
                                        expected=(204,), observe=False)
        finally:
            if self.client:
                self.client.close()
            if self.relay:
                self.relay.close()

"""Numeric experiment identity and offline storage audit after owners have exited."""
import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import platform
import sqlite3
import ssl
from .contract import fingerprint, require


def environment(root):
    mem = {l.split(':')[0]: int(l.split()[1]) * 1024 for l in Path('/proc/meminfo').read_text().splitlines()
           if l.startswith(('MemTotal:', 'MemAvailable:', 'SwapTotal:', 'SwapFree:'))}
    model = next((l.split(':', 1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines()
                  if l.startswith('model name')), '')
    identity = dict(os=platform.system(), arch=platform.machine(), kernel=platform.release(),
                    cpu_count=os.cpu_count(), cpu_model=model, memory_total_bytes=mem['MemTotal'],
                    python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
                    host_sha256=hashlib.sha256(platform.node().encode()).hexdigest(),
                    filesystem_block_bytes=os.statvfs(root).f_frsize)
    return dict(identity=identity, available_memory_bytes=mem['MemAvailable'],
                swap_free_bytes=mem['SwapFree'], load1_5_15=list(os.getloadavg()))


def tool_fingerprint():
    root = Path(__file__).parent
    files = sorted(root.glob('*.py')) + [root.parent / 'fleet_load_gate.py']
    return fingerprint({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})


def offline_audit(fleet):
    """Open only invocation-owned DBs after ALL Fleet processes have been reaped."""
    require(fleet.processes.cleaned and all(e['process'].returncode is not None
                                          for e in fleet.processes.entries), 'live_journal_read_forbidden')
    journals = {}
    for agent, info in fleet.agents.items():
        path = info['directory'] / 'agent/journal/reports.sqlite3'
        require(path.is_file() and not path.is_symlink(), 'agent_journal_missing')
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
            counts = {table: db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                      for table in ('reports', 'executions', 'sensitive_file_parents')}
        nonce = info['directory'] / 'agent/task_nonces.log'
        counts['nonce_lines'] = len(nonce.read_bytes().splitlines()) if nonce.exists() else 0
        counts['database_bytes'] = path.stat().st_size
        journals[agent] = counts
    path = fleet.root / 'controller/controller/fleet.db'
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        controller = {table: db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                      for table in ('jobs', 'task_assignments', 'job_output_chunks', 'audit_events',
                                    'controller_report_inbox', 'controller_report_receipts', 'facts_snapshots', 'metrics_snapshots')}
        controller['non_success_jobs']=db.execute("SELECT count(*) FROM jobs WHERE status!='success'").fetchone()[0]
        if fleet.spec['measurement'].get('recovery_observation_seconds'):
            controller['unknown_assignments']=db.execute("SELECT count(*) FROM task_assignments WHERE status='failed' AND last_error='execution_outcome_unknown'").fetchone()[0]
    controller['database_bytes'] = path.stat().st_size
    return dict(offline=True, all_owners_reaped=True, agents=journals, controller=controller,
                passed=all(v['reports'] == 0 and v['executions'] == 0 and v['sensitive_file_parents'] == 0
                           for v in journals.values()))

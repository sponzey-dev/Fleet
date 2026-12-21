"""Bounded Linux process/fixture observations; never opens live Agent SQLite."""
import os
from pathlib import Path
import shutil
import threading
import time
from .contract import ContractError, require


class Budget:
    def __init__(self, limits):
        self.limits = limits
        self.cpu_streak = 0

    def check(self, sample):
        b = self.limits
        for field, ceiling, reason in (('rss_bytes', 'rss_bytes', 'rss_budget'),
                                       ('fixture_bytes', 'fixture_bytes', 'disk_growth_budget'),
                                       ('fixture_processes', 'max_processes', 'process_budget')):
            if sample[field] > b[ceiling]:
                return reason
        if sample['available_disk_bytes'] < b['min_disk_free_bytes']:
            return 'free_disk_budget'
        self.cpu_streak = self.cpu_streak + 1 if sample['cpu_percent'] > b['cpu_percent'] else 0
        return 'cpu_budget' if self.cpu_streak >= b['cpu_over_limit_samples'] else None


def process_stat(pid, page_size, ticks):
    try:
        value = Path('/proc', str(pid), 'stat').read_text().rpartition(')')[2].split()
        return dict(ppid=int(value[1]), start=int(value[19]), rss_bytes=int(value[21]) * page_size,
                    cpu_seconds=(int(value[11]) + int(value[12])) / ticks)
    except (OSError, ValueError, IndexError):
        return None


class CumulativeCpu:
    """Retain sampled child CPU once on exit; only live identities occupy memory.

    Short children entirely between observations can be missed. This is sampled
    process accounting, not cgroup/kernel task accounting or an enforced limit.
    """
    def __init__(self):
        self.live = {}
        self.finished = {role: 0.0 for role in ('controller', 'agent', 'generator')}

    def update(self, identities):
        for key, (role, seconds) in self.live.items():
            if key not in identities:
                self.finished[role] += seconds
        current = {}
        for key, (role, seconds) in identities.items():
            previous = self.live.get(key)
            current[key] = (role, max(seconds, previous[1]) if previous else seconds)
        self.live = current
        totals = dict(self.finished)
        for role, seconds in current.values():
            totals[role] += seconds
        return totals


class Observer:
    def __init__(self, fleet, spec, stop):
        require(Path('/proc/self/stat').exists(), 'linux_observer_required')
        self.fleet = fleet
        self.spec = spec
        self.stop = stop
        self.done = threading.Event()
        self.samples = []
        self.failure = None
        self.page_size = os.sysconf('SC_PAGE_SIZE')
        self.ticks = os.sysconf('SC_CLK_TCK')
        self.budget = Budget(spec['limits'])
        self.thread = None
        self.observation_seconds = 0
        self.observation_cpu_seconds = 0
        self.started = time.monotonic()
        self.cpu = CumulativeCpu()

    def sample(self):
        roots = {e['process'].pid: e['role'] for e in self.fleet.processes.entries}
        roots[os.getpid()] = 'generator'
        entries = {}
        for path in Path('/proc').iterdir():
            if path.name.isdigit():
                value = process_stat(int(path.name), self.page_size, self.ticks)
                if value:
                    entries[int(path.name)] = value
        roles = dict(roots)
        while True:
            added = {pid: roles[value['ppid']] for pid, value in entries.items()
                     if pid not in roles and value['ppid'] in roles}
            if not added:
                break
            roles.update(added)
        groups = {role: dict(rss_bytes=0, cpu_seconds=0) for role in ('controller', 'agent', 'generator')}
        require(all(pid in entries and entries[pid]['rss_bytes'] > 0 for pid in roots), 'owned_runtime_exited')
        identities = {}
        for pid, role in roles.items():
            if pid in entries:
                groups[role]['rss_bytes'] += entries[pid]['rss_bytes']
                identities[(pid, entries[pid]['start'])] = (role, entries[pid]['cpu_seconds'])
        for role, seconds in self.cpu.update(identities).items():
            groups[role]['cpu_seconds'] = seconds
        now = time.monotonic()
        cpu = sum(g['cpu_seconds'] for g in groups.values())
        previous = self.samples[-1] if self.samples else None
        percent = max(0, cpu - previous['cpu_seconds']) / max(.001, now - previous['_monotonic']) * 100 if previous else 0
        sizes = 0
        for p in self.fleet.root.rglob('*'):
            try:
                if p.is_file() and not p.is_symlink():
                    sizes += p.stat().st_size
            except FileNotFoundError:
                pass  # SQLite rollback journals and owned short-lived files.
        return dict(elapsed_seconds=now - self.started, _monotonic=now,
                    rss_bytes=sum(g['rss_bytes'] for g in groups.values()), cpu_seconds=cpu,
                    cpu_percent=percent, roles=groups, fixture_processes=len(set(roles) & set(entries)),
                    fixture_bytes=sizes, available_disk_bytes=shutil.disk_usage(self.fleet.root).free)

    def start(self):
        def observe():
            try:
                while not self.done.is_set():
                    started = time.monotonic()
                    cpu_started = time.thread_time()
                    sample = self.sample()
                    self.samples.append(sample)
                    self.observation_seconds += time.monotonic() - started
                    self.observation_cpu_seconds += time.thread_time() - cpu_started
                    require(not any(e['probe_failure'] for e in self.fleet.processes.entries), 'owner_probe_failed')
                    reason = self.budget.check(sample)
                    if reason:
                        self.failure = reason
                        self.stop.set()
                        break
                    self.done.wait(self.spec['measurement']['sample_ms'] / 1000)
            except Exception as error:
                self.failure = str(error) if isinstance(error, ContractError) else type(error).__name__
                self.stop.set()
        self.thread = threading.Thread(target=observe, name='fleet-load-observer', daemon=False)
        self.thread.start()
        return self

    def close(self):
        self.done.set()
        if self.thread:
            self.thread.join(timeout=5)
            require(not self.thread.is_alive(), 'observer_join_deadline')
        for sample in self.samples:
            sample.pop('_monotonic', None)
        return dict(samples=self.samples, observation_seconds=self.observation_seconds, observation_cpu_seconds=self.observation_cpu_seconds,
                    failure=self.failure, resolution_ms=self.spec['measurement']['sample_ms'])

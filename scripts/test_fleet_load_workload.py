"""Scheduling, synthetic host effects and resource stops are deterministic."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import threading
import time
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.contract import ContractError, Profile
from fleet_load.workload import command_code, schedule, execute_job, wait_for_slot
from fleet_load.observer import Budget, CumulativeCpu


class WorkloadTests(unittest.TestCase):
    def test_disjoint_workers_and_exact_job_assignment_counts(self):
        result = schedule(['a', 'b', 'c', 'd', 'e'], 2, 7, 42, 0)
        self.assertEqual(len(result), 2)
        self.assertFalse(set(result[0]['targets']) & set(result[1]['targets']))
        self.assertEqual(sum(len(w['job_ids']) for w in result), 7)
        self.assertEqual(len({j for w in result for j in w['job_ids']}), 7)
        self.assertEqual(result, schedule(['a', 'b', 'c', 'd', 'e'], 2, 7, 42, 0))
        with self.assertRaises(ContractError):
            schedule(['a'], 2, 1, 0, 0)

    def test_command_writes_exact_synthetic_output_and_countable_effect(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, 'markers').mkdir()
            for _ in range(2):
                result = subprocess.run([sys.executable, '-c', command_code('job-1', 4096, 0)],
                                        cwd=temp, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'x' * 4096)
                self.assertEqual(result.stderr, b'')
            self.assertEqual(Path(temp, 'markers/job-1').read_bytes(), b'effect\neffect\n')
        with self.assertRaises(ContractError):
            command_code('../outside', 1, 0)

    def test_job_payload_acknowledges_risk_and_ambiguous_post_uses_same_id(self):
        calls = []
        class FailedClient:
            def request(self, method, path, body=None, **kwargs):
                calls.append((method, path, body))
                if method == 'POST':
                    raise ContractError('synthetic_io_error')
                return {}
        spec = Profile.load(Path(__file__).parent / 'fleet_load/profiles/calibration.json').to_dict()
        with self.assertRaisesRegex(ContractError, 'no_retry'):
            execute_job(SimpleNamespace(), FailedClient(), spec, 'stable-1', ['a'], [],
                        threading.Event(), time.monotonic() + 10)
        self.assertEqual([c[:2] for c in calls], [('POST', '/api/jobs/command'), ('GET', '/api/jobs/stable-1')])
        self.assertIs(calls[0][2].get('confirmed_high_risk'), True)
        self.assertEqual(calls[0][2]['nonce_prefix'], 'stable-1')

    def test_cpu_does_not_drop_or_double_count_when_a_child_exits_or_pid_is_reused(self):
        cpu = CumulativeCpu()
        self.assertAlmostEqual(cpu.update({(1, 1): ('agent', 1.0), (2, 1): ('agent', .1)})['agent'], 1.1)
        self.assertAlmostEqual(cpu.update({(1, 1): ('agent', 2.0)})['agent'], 2.1)
        self.assertAlmostEqual(cpu.update({(1, 1): ('agent', 2.0), (2, 2): ('agent', .2)})['agent'], 2.3)
        self.assertEqual(len(cpu.live), 2)
        self.assertAlmostEqual(cpu.update({(1, 1): ('agent', 2.0)})['agent'], 2.3)
        self.assertEqual(len(cpu.live), 1)

    def test_paced_slot_is_cancelable_and_never_catches_up_by_sending_a_burst(self):
        class Clock:
            value=0.0
            def now(self):return self.value
        class Stop:
            canceled=False
            def is_set(self):return self.canceled
            def wait(self, seconds):clock.value+=seconds
        clock=Clock();stop=Stop()
        self.assertEqual(wait_for_slot(0,2,15000,stop,100,.1,clock.now),30)
        self.assertAlmostEqual(clock.value,30)
        clock.value=46
        with self.assertRaisesRegex(ContractError,'slot_missed'):
            wait_for_slot(0,3,15000,stop,100,.1,clock.now)
        stop.canceled=True
        with self.assertRaises(ContractError):wait_for_slot(0,4,15000,stop,100,.1,clock.now)
        stop.canceled=False
        with self.assertRaises(ContractError):wait_for_slot(0,10,15000,stop,100,.1,clock.now)

    def test_sustained_cpu_and_immediate_resource_stop(self):
        spec = Profile.load(Path(__file__).parent / 'fleet_load/profiles/calibration.json').to_dict()
        budget = Budget(spec['limits'])
        sample = dict(rss_bytes=1, fixture_bytes=1, available_disk_bytes=10 ** 12,
                      fixture_processes=5, cpu_percent=151)
        for _ in range(19):
            self.assertIsNone(budget.check(sample))
        self.assertEqual(budget.check(sample), 'cpu_budget')
        budget = Budget(spec['limits'])
        self.assertEqual(budget.check(dict(sample, rss_bytes=2 ** 40)), 'rss_budget')
        self.assertEqual(budget.check(dict(sample, fixture_bytes=2 ** 40)), 'disk_growth_budget')
        self.assertEqual(budget.check(dict(sample, available_disk_bytes=0)), 'free_disk_budget')
        self.assertEqual(budget.check(dict(sample, fixture_processes=33)), 'process_budget')


if __name__ == '__main__':
    unittest.main()

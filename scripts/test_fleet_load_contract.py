"""Reject incomparable or deceptively successful load evidence without processes."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.contract import ContractError, Profile, fingerprint, validate_report

PROFILE_PATH = Path(__file__).parent / 'fleet_load/profiles/calibration.json'


class ProfileContractTests(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads(PROFILE_PATH.read_text())

    def test_roundtrip_is_immutable_and_canonical(self):
        p = Profile.parse(self.spec)
        before = p.sha256
        self.spec['workload']['agents'] = 99
        changed = p.to_dict()
        changed['workload']['agents'] = 99
        self.assertEqual(p.sha256, before)
        self.assertEqual(p.to_dict()['workload']['agents'], 4)
        self.assertEqual(p.sha256, fingerprint(p.to_dict()))

    def test_malformed_profiles_fail_closed(self):
        cases = [
            ('workload', 'agents', True), ('workload', 'agents', 0),
            ('workload', 'fanout', 5), ('workload', 'active_per_agent', 2),
            ('workload', 'output_bytes', -1), ('workload', 'jobs', 0),
            ('measurement', 'poll_ms', 0), ('measurement', 'repeats', 0), ('measurement', 'initial_data', 'aged'),
            ('limits', 'request_seconds', float('nan')),
            ('limits', 'wall_seconds', 1), ('limits', 'rss_bytes', 0),
            ('topology', 'agent_kind', 'synthetic'), ('topology', 'build', 'debug'),
            ('topology', 'transport', 'http'), ('topology', 'store', 'postgres'),
        ]
        for group, field, value in cases:
            with self.subTest(group=group, field=field, value=value):
                spec = copy.deepcopy(self.spec)
                spec[group][field] = value
                with self.assertRaises(ContractError):
                    Profile.parse(spec)
        for mutate in (lambda x: x.pop('limits'), lambda x: x.update({'extra': 1}),
                       lambda x: x['workload'].update({'extra': 1})):
            spec = copy.deepcopy(self.spec)
            mutate(spec)
            with self.assertRaises(ContractError):
                Profile.parse(spec)


class ReportContractTests(unittest.TestCase):
    def setUp(self):
        self.profile = Profile.parse(json.loads(PROFILE_PATH.read_text()))
        self.report = {
            'schema': 1, 'profile_sha256': self.profile.sha256,
            'experiment_sha256': '1' * 64, 'source_sha256': '2' * 64,
            'binary_sha256': '3' * 64, 'tool_sha256': '4' * 64,
            'metrics_version': 1, 'run_index': 0, 'status': 'passed',
            'expected_requests': 2, 'completed_requests': 2,
            'samples': [{'kind': 'http', 'duration_seconds': .01, 'ok': True,
                         'expected_error': False, 'code': 'ok'} for _ in range(2)],
            'oracle': {'passed': True}, 'cleanup': {'passed': True},
        }

    def test_valid_structural_report(self):
        validate_report(self.report, self.profile, '1' * 64)

    def test_missing_failure_and_incomparable_evidence_rejected(self):
        mutations = [
            lambda r: r.update(profile_sha256='0' * 64),
            lambda r: r.update(experiment_sha256='0' * 64),
            lambda r: r.update(binary_sha256='not-a-hash'),
            lambda r: r['samples'].pop(),
            lambda r: r['samples'][0].update(ok=False, code='request_failed'),
            lambda r: r['samples'][0].update(duration_seconds=float('inf')),
            lambda r: r.update(status='incomplete'),
            lambda r: r.update(oracle={'passed': False}),
            lambda r: r.update(cleanup={'passed': False}),
            lambda r: r.pop('source_sha256'),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                report = copy.deepcopy(self.report)
                mutate(report)
                with self.assertRaises(ContractError):
                    validate_report(report, self.profile, '1' * 64)


if __name__ == '__main__':
    unittest.main()

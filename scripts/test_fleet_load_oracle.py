"""Load truth checks must fail on plausible-looking but incorrect results."""
import copy
import hashlib
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.contract import ContractError
from fleet_load.metrics import summarize
from fleet_load.oracle import check_job, assemble_fragments


class MetricsTests(unittest.TestCase):
    def test_nearest_rank_and_all_failure_denominators(self):
        samples = [dict(kind='http', duration_seconds=i / 1000, ok=i != 1,
                        expected_error=i == 1, code='expected_fault' if i == 1 else 'ok')
                   for i in range(1, 101)]
        result = summarize(samples)
        self.assertEqual(result['http']['count'], 100)
        self.assertEqual(result['http']['errors'], 1)
        self.assertEqual(result['http']['expected_errors'], 1)
        self.assertEqual(result['http']['error_rate'], .01)
        self.assertEqual(result['http']['p50_seconds'], .05)
        self.assertEqual(result['http']['p99_seconds'], .099)
        with self.assertRaises(ContractError):
            summarize([dict(samples[0], duration_seconds=float('nan'))])
        self.assertEqual(summarize([]), {})


class OracleTests(unittest.TestCase):
    def setUp(self):
        self.job = dict(id='job-load-1', status='success', target_count=2,
                        target_agent_ids=['agent-a', 'agent-b'], target_agents=[
                            dict(agent_id=a, assignment_status='succeeded', last_error='')
                            for a in ('agent-a', 'agent-b')])
        self.markers = {'agent-a': 1, 'agent-b': 1}
        self.chunks = [dict(job_id='job-load-1', agent_id=a, stream='stdout',
                            sequence=i, data=value)
                       for a in ('agent-a', 'agent-b') for i, value in enumerate(('ab', 'cd'))]

    def check(self):
        return check_job(self.job, 'job-load-1', ['agent-a', 'agent-b'], self.markers,
                         self.chunks, b'abcd')

    def test_canonical_success_and_digest_only_report(self):
        result = self.check()
        self.assertTrue(result['passed'])
        self.assertEqual(result['assignments'], 2)
        self.assertEqual(result['output_sha256'], hashlib.sha256(b'abcd').hexdigest())
        self.assertNotIn('data', str(result))

    def test_false_success_wrong_owner_duplicate_effect_gap_and_late_error(self):
        cases = [
            lambda: self.job.update(id='other'),
            lambda: self.job.update(status='failed'),
            lambda: self.job.update(target_agent_ids=['agent-a', 'agent-c']),
            lambda: self.job.update(target_count=1),
            lambda: self.job['target_agents'][0].update(assignment_status='started'),
            lambda: self.job['target_agents'][0].update(last_error='execution_outcome_unknown'),
            lambda: self.job['target_agents'].append(copy.deepcopy(self.job['target_agents'][0])),
            lambda: self.markers.update({'agent-a': 2}),
            lambda: self.chunks.pop(),
            lambda: self.chunks[1].update(sequence=2),
            lambda: self.chunks.append(copy.deepcopy(self.chunks[0])),
            lambda: self.chunks[0].update(data='bad'),
            lambda: self.chunks[0].update(agent_id='foreign'),
            lambda: self.chunks[0].update(stream='stderr'),
            lambda: self.chunks[0].update(job_id='foreign'),
        ]
        for mutate in cases:
            self.setUp()
            mutate()
            with self.subTest(mutation=mutate), self.assertRaises(ContractError):
                self.check()


class FragmentTests(unittest.TestCase):
    def test_contiguous_unicode_fragments_and_bad_offsets(self):
        fragments = [dict(chunk_key='1', agent_id='agent-a', stream='stdout', sequence='0',
                          offset_bytes='0', total_bytes='4', data='é'),
                     dict(chunk_key='1', agent_id='agent-a', stream='stdout', sequence='0',
                          offset_bytes='2', total_bytes='4', data='ab')]
        self.assertEqual(assemble_fragments('j', fragments, 4)[0]['data'], 'éab')
        for field, value in [('offset_bytes', '3'), ('total_bytes', '5'), ('sequence', '1')]:
            changed = copy.deepcopy(fragments)
            changed[1][field] = value
            with self.assertRaises(ContractError):
                assemble_fragments('j', changed, 4)
        for changed in [fragments[:1], fragments + fragments, fragments[::-1]]:
            with self.assertRaises(ContractError):
                assemble_fragments('j', changed, 4)
        with self.assertRaises(ContractError):
            assemble_fragments('j', fragments, 3)


if __name__ == '__main__':
    unittest.main()

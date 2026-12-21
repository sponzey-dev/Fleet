"""D-008 cannot pass with missing/weakened policy or incomparable evidence."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).parent))
from fleet_load.contract import ContractError, Profile, canonical
from fleet_load.baseline import bundle
from fleet_load.acceptance import make_policy, validate_policy, compare
from test_fleet_load_baseline import report
from fleet_load.metrics import summarize


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.profile=Profile.load(Path(__file__).parent/'fleet_load/profiles/representative-candidate.json')
        self.before=bundle([report(self.profile,i) for i in range(3)],self.profile)
        self.policy=make_policy(self.before,self.profile,confirmed=True)

    def after(self, factor=.6):
        rows=copy.deepcopy(self.before['runs'])
        for r in rows:
            r['source_sha256']='a'*64;r['binary_sha256']='b'*64
            for s in r['samples']:
                if s['kind']=='terminal_observed':s['duration_seconds']*=factor
            r['summary']=summarize(r['samples'])
        return bundle(rows,self.profile)

    def test_missing_unconfirmed_and_weakened_policy_rejected(self):
        with self.assertRaises(ContractError):make_policy(self.before,self.profile,confirmed=False)
        for mutate in (lambda p:p.update(confirmed=False),
                       lambda p:p['criteria'].update(minimum_improvement=.01),
                       lambda p:p['criteria'].update(api_regression=.5),
                       lambda p:p['criteria'].update(primary_median_ceiling_seconds=999),
                       lambda p:p.update(reference_sha256='0'*64)):
            p=copy.deepcopy(self.policy);mutate(p)
            with self.assertRaises(ContractError):validate_policy(p,self.before,self.profile)
        with self.assertRaises(ContractError):compare(None,self.before,self.before,self.after(),self.profile)

    def test_improvement_and_every_regression_are_checked(self):
        result=compare(self.policy,self.before,self.before,self.after(),self.profile)
        self.assertTrue(result['passed'])
        self.assertFalse(compare(self.policy,self.before,self.before,self.after(.9),self.profile)['passed'])
        bad=self.after()
        for r in bad['runs']:
            for s in r['samples']:
                if s.get('operation')=='job_approve':s['duration_seconds']*=2
            r['summary']=summarize(r['samples'])
        bad=bundle(bad['runs'],self.profile)
        self.assertFalse(compare(self.policy,self.before,self.before,bad,self.profile)['passed'])

    def test_tool_environment_or_workload_changes_are_incomparable(self):
        for field in ('tool_sha256','experiment_sha256','profile_sha256'):
            candidate=self.after()
            for r in candidate['runs']:r[field]='f'*64
            candidate['identity'][field]='f'*64
            with self.assertRaises(ContractError):compare(self.policy,self.before,self.before,candidate,self.profile)


if __name__=='__main__':unittest.main()

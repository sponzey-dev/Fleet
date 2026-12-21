"""A transport interruption may lose dispatch, never authorize reexecution."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).parent))
from fleet_load.contract import ContractError
from fleet_load.oracle import check_fault_job

class FaultOracleTests(unittest.TestCase):
    def test_unknown_is_explicit_and_never_success_or_duplicate(self):
        job=dict(id='j',status='partial_success',target_count=2,target_agent_ids=['a','b'],
                 target_agents=[dict(agent_id='a',assignment_status='succeeded',last_error=''),
                                dict(agent_id='b',assignment_status='failed',last_error='execution_outcome_unknown')])
        chunks=[dict(job_id='j',agent_id='a',stream='stdout',sequence=0,data='xxxx')]
        proof=check_fault_job(job,'j',['a','b'],{'a':1,'b':0},chunks,4)
        self.assertEqual(proof['unknown_assignments'],1);self.assertEqual(proof['marker_count'],1)
        for mutate in (lambda j:j.update(status='success'),
                       lambda j:j['target_agents'][1].update(last_error='unrelated_failure')):
            changed=copy.deepcopy(job);mutate(changed)
            with self.assertRaises(ContractError):check_fault_job(changed,'j',['a','b'],{'a':1,'b':0},chunks,4)
        with self.assertRaises(ContractError):check_fault_job(job,'j',['a','b'],{'a':1,'b':2},chunks,4)
        with self.assertRaises(ContractError):check_fault_job(job,'j',['a','b'],{'a':1,'b':0},[],4)
        with self.assertRaises(ContractError):check_fault_job(job,'j',['a','b'],{'a':1,'b':0},chunks+[dict(chunks[0],agent_id='b',sequence=1)],4)

if __name__=='__main__':unittest.main()

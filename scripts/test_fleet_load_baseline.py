"""A baseline requires complete, mutually consistent repetitions and truth evidence."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.contract import ContractError, Profile, fingerprint
from fleet_load.metrics import summarize
from fleet_load.baseline import validate_run, capture, verify


def report(profile, index=0):
    p = profile.to_dict()
    w = p['workload']
    jobs = []
    for i in range(w['jobs']):
        group = i % (w['agents'] // w['fanout'])
        targets = ['agent-load-%04d' % n for n in range(group * w['fanout'], (group + 1) * w['fanout'])]
        jobs.append(dict(passed=True, job_id='load-%d-%d-%d' % (p['measurement']['seed'], index, i),
                         assignments=w['fanout'], marker_count=w['fanout'], target_ids=targets,
                         output_bytes_per_assignment=w['output_bytes'],
                         output_sha256=hashlib.sha256(b'x' * w['output_bytes']).hexdigest()))
    samples = []
    for _ in jobs:
        for op in ('job_create', 'job_detail', 'job_approve', 'job_detail', 'output_page', 'job_detail'):
            samples.append(dict(kind='http', duration_seconds=.01, ok=True, expected_error=False, code='ok', operation=op))
        samples.append(dict(kind='terminal_observed', duration_seconds=.2, ok=True, expected_error=False, code='ok'))
    for i in range(w['api_reads']):
        samples.append(dict(kind='http', duration_seconds=.01, ok=True, expected_error=False, code='ok',
                            operation='agents_read' if i % 2 == 0 else 'jobs_read'))
    total = (w['jobs'] + w['warmup_jobs']) * w['fanout']
    r = dict(schema=1, profile_sha256=profile.sha256, experiment_sha256='1'*64, source_sha256='2'*64,
             binary_sha256='3'*64, tool_sha256='4'*64, metrics_version=1, run_index=index,
             status='passed', agent_kind='real', auth='personal', transport='https', real_agents=w['agents'],
             expected_requests=sum(s['kind']=='http' for s in samples),
             completed_requests=sum(s['kind']=='http' for s in samples), samples=samples,
             summary=summarize(samples), jobs=jobs,
             oracle=dict(passed=True, jobs=w['jobs'], assignments=w['jobs']*w['fanout']),
             cleanup=dict(passed=True), process_cleanup=True, warmup_jobs=w['warmup_jobs'],
             storage=dict(passed=True, offline=True, all_owners_reaped=True,
                          agents={'agent-load-%04d' % a: dict(reports=0, executions=0, sensitive_file_parents=0,
                                                            nonce_lines=total//w['agents'], database_bytes=4096)
                                  for a in range(w['agents'])},
                          controller=dict(jobs=w['jobs']+w['warmup_jobs'], task_assignments=total,
                                          controller_report_inbox=total*4, controller_report_receipts=total*4)),
             resources=dict(failure=None, samples=[dict(elapsed_seconds=i, rss_bytes=1024, cpu_seconds=i,
                                                       cpu_percent=1, fixture_bytes=4096, available_disk_bytes=2**40,
                                                       fixture_processes=w['agents']+2) for i in range(2)]),
             owner_probes=[dict(role='controller', failure=None, samples=[dict(event='controller_store_timing')])] +
                          [dict(role='agent', failure=None, samples=[dict(event='agent_journal_timing')]) for _ in range(w['agents'])])
    r['warmup_samples'] = [copy.deepcopy(s) for _ in range(w['warmup_jobs']) for s in samples[:7]]
    r['warmup_expected_requests'] = sum(s['kind']=='http' for s in r['warmup_samples'])
    r['environment'] = dict(identity=dict(os='Linux',arch='x86_64',cpu_count=2))
    r['experiment_sha256'] = fingerprint(dict(profile=profile.sha256,metrics_version=1,tool=r['tool_sha256'],environment=r['environment']['identity']))
    return r


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.profile = Profile.load(Path(__file__).parent/'fleet_load/profiles/calibration.json')
        self.run = report(self.profile)

    def test_consistent_full_evidence_is_required(self):
        validate_run(self.run, self.profile)
        mutations = [lambda r:r.update(unexpected_raw_payload='synthetic-canary'), lambda r:r['jobs'].pop(), lambda r:r['jobs'][0].update(marker_count=2+1),
                     lambda r:r['jobs'][0].update(target_ids=['foreign','agent-load-0001']),
                     lambda r:r['jobs'][0].update(output_sha256='0'*64),
                     lambda r:r['oracle'].update(assignments=1), lambda r:r['summary']['http'].update(errors=0.5),
                     lambda r:r['storage']['agents']['agent-load-0000'].update(reports=1),
                     lambda r:r['storage']['controller'].update(controller_report_receipts=1),
                     lambda r:r['resources']['samples'].clear(),
                     lambda r:r['owner_probes'].pop(), lambda r:r.update(real_agents=3),
                     lambda r:r.update(process_cleanup=False)]
        for mutate in mutations:
            r=copy.deepcopy(self.run);mutate(r)
            with self.subTest(mutation=mutate),self.assertRaises(ContractError):validate_run(r,self.profile)

    def test_all_repetitions_must_match_and_verify_is_read_only(self):
        runs=[report(self.profile,i) for i in range(3)]
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'baseline.json'
            for bad in (runs[:2], [runs[0],runs[0],runs[2]],
                        [runs[0],dict(runs[1],binary_sha256='a'*64),runs[2]]):
                with self.assertRaises(ContractError):capture(path,bad,self.profile)
                self.assertFalse(path.exists())
            capture(path,runs,self.profile)
            before=path.read_bytes()
            verify(path,self.profile)
            self.assertEqual(before,path.read_bytes())
            with self.assertRaises(ContractError):capture(path,runs,self.profile)
            self.assertEqual(before,path.read_bytes())

    def test_fault_requires_observed_reconnect_and_bounded_pause_proof(self):
        for kind in ('disconnect-one','reconnect-all','pause-downstream'):
            spec=self.profile.to_dict();spec['measurement'].update(fault=kind,fault_seconds=1)
            profile=Profile.parse(spec);run=report(profile)
            with self.assertRaisesRegex(ContractError,'fault_proof_missing'):validate_run(run,profile)
            count=1 if kind=='disconnect-one' else spec['workload']['agents']
            run['fault']=dict(triggered=True,ended=True,failure=None,peak_buffer_bytes=65536,
                              dropped_connections=count,connections_accepted=spec['workload']['agents']+count,
                              paused_seconds=1)
            validate_run(run,profile)
            field='paused_seconds' if kind=='pause-downstream' else 'connections_accepted'
            run['fault'][field]=0
            with self.assertRaises(ContractError):validate_run(run,profile)

    def test_expected_unknown_requires_exact_offline_and_failure_denominators(self):
        from fleet_load.oracle import check_fault_job
        spec=self.profile.to_dict();spec['measurement'].update(fault='disconnect-one',fault_seconds=1,recovery_observation_seconds=390)
        profile=Profile.parse(spec);run=report(profile)
        run['fault']=dict(triggered=True,ended=True,failure=None,peak_buffer_bytes=1,
                          dropped_connections=1,connections_accepted=spec['workload']['agents']+1)
        for index,row in enumerate(run['jobs']):
            targets=row['target_ids'];unknown=targets[-1] if index==0 else None
            job=dict(id=row['job_id'],target_count=len(targets),target_agent_ids=targets,
                     status='partial_success' if unknown else 'success',
                     target_agents=[dict(agent_id=a,assignment_status='failed' if a==unknown else 'succeeded',
                                         last_error='execution_outcome_unknown' if a==unknown else '') for a in targets])
            chunks=[dict(job_id=row['job_id'],agent_id=a,stream='stdout',sequence=0,data='x'*spec['workload']['output_bytes']) for a in targets if a!=unknown]
            run['jobs'][index]=check_fault_job(job,row['job_id'],targets,{a:int(a!=unknown) for a in targets},chunks,spec['workload']['output_bytes'])
        sample=next(s for s in run['samples'] if s['kind']=='terminal_observed')
        sample.update(ok=False,expected_error=True,code='expected_fault')
        run['summary']=summarize(run['samples'])
        run['storage']['controller'].update(non_success_jobs=1,unknown_assignments=1)
        run['storage']['agents'][run['jobs'][0]['target_ids'][-1]]['nonce_lines']-=1
        validate_run(run,profile)
        for mutate in (lambda r:r['storage']['controller'].update(unknown_assignments=0),
                       lambda r:r['samples'].remove(next(s for s in r['samples'] if s.get('expected_error'))),
                       lambda r:r['jobs'][0]['fault_outcomes'][0].update(markers=2)):
            changed=copy.deepcopy(run);mutate(changed)
            with self.assertRaises(ContractError):validate_run(changed,profile)


if __name__=='__main__':unittest.main()

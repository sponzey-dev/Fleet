"""Strict full-run evidence and explicit immutable repeated baseline capture.

Validation establishes consistency, not a capacity/SLA or numerical performance
pass. Performance policy is separately confirmed after the actual baseline.
"""
import hashlib
import json
import os
from pathlib import Path
from .contract import ContractError, canonical, fingerprint, integer, number, require, validate_report
from .metrics import summarize
from .observer import Budget
from .workload import schedule
from .oracle import check_fault_job


def validate_run(run, profile):
    p = profile.to_dict()
    w = p['workload']
    allowed = set(('schema status profile_sha256 binary_sha256 tool_sha256 metrics_version run_index '
                   'agent_kind auth transport samples jobs oracle cleanup source_sha256 environment '
                   'experiment_sha256 real_agents warmup_samples warmup_jobs warmup_expected_requests '
                   'bootstrap_resources resources workload_seconds drain setup_diagnostics expected_requests '
                   'process_cleanup owner_probes storage duration_seconds completed_requests summary http_operations pacing idle_observation fault').split())
    require(isinstance(run, dict) and set(run) <= allowed, 'unknown_report_fields')
    identity = run.get('environment', {}).get('identity', {})
    require(identity.get('os') == 'Linux', 'linux_environment_required')
    require(run.get('experiment_sha256') == fingerprint(dict(profile=profile.sha256, metrics_version=1,
                tool=run.get('tool_sha256'), environment=identity)), 'environment_fingerprint_mismatch')
    validate_report(run, profile, run.get('experiment_sha256'))
    require(run.get('agent_kind') == 'real' and run.get('auth') == 'personal' and
            run.get('transport') == 'https', 'runtime_kind_mismatch')
    integer(run.get('real_agents'), w['agents'], w['agents'])
    require(run.get('process_cleanup') is True, 'process_cleanup_missing')
    fault = p['measurement']['fault']
    if fault != 'none':
        proof = run.get('fault', {})
        require(proof.get('triggered') is True and proof.get('ended') is True and
                proof.get('failure') is None, 'fault_proof_missing')
        integer(proof.get('peak_buffer_bytes'), 0, 65536)
        if fault == 'pause-downstream':
            number(proof.get('paused_seconds'), p['measurement']['fault_seconds'], p['limits']['wall_seconds'])
        else:
            integer(proof.get('dropped_connections'), 1 if fault == 'disconnect-one' else w['agents'], w['agents'])
            require(proof.get('connections_accepted', 0) >= w['agents']+proof['dropped_connections'], 'reconnect_missing')
    minimum=p['measurement'].get('min_workload_seconds',0)
    if minimum:
        number(run.get('workload_seconds'),minimum,p['limits']['wall_seconds'])
    period=w.get('job_period_ms',0)
    if period:
        pacing=run.get('pacing',[])
        require(len(pacing)==w['jobs'],'pacing_samples_missing')
        require(all(0<=v['actual_seconds']-v['planned_seconds']<=p['measurement']['poll_ms']/1000 for v in pacing),'paced_slot_missed')
    integer(run.get('warmup_jobs'), w['warmup_jobs'], w['warmup_jobs'])
    require(run.get('summary') == summarize(run['samples']), 'summary_mismatch')
    rows = run.get('jobs')
    require(isinstance(rows, list) and len(rows) == w['jobs'], 'job_proofs_missing')
    agents = ['agent-load-%04d' % i for i in range(w['agents'])]
    assignments = {job: set(worker['targets']) for worker in schedule(agents, w['fanout'], w['jobs'],
                    p['measurement']['seed'], run['run_index']) for job in worker['job_ids']}
    require(len({row.get('job_id') for row in rows}) == len(rows), 'job_proof_duplicate')
    digest = hashlib.sha256(b'x' * w['output_bytes']).hexdigest()
    recovery=p['measurement'].get('recovery_observation_seconds',0)
    unknown_jobs=unknown_assignments=observed_markers=0
    for row in rows:
        if recovery:
            expected=assignments.get(row.get('job_id'))
            require(expected is not None,'fault_job_unknown')
            outcomes=row.get('fault_outcomes',[])
            require(len(outcomes)==w['fanout'] and {v.get('agent_id') for v in outcomes}==expected,'fault_outcomes_missing')
            for value in outcomes:
                require(type(value.get('unknown')) is bool,'fault_outcome_type')
                integer(value.get('output_bytes'),0,w['output_bytes'])
            count=sum(v['unknown'] for v in outcomes)
            job=dict(id=row['job_id'],target_count=len(expected),target_agent_ids=sorted(expected),
                     status='success' if count==0 else ('failed' if count==len(expected) else 'partial_success'),
                     target_agents=[dict(agent_id=v['agent_id'],assignment_status='failed' if v['unknown'] else 'succeeded',
                                         last_error='execution_outcome_unknown' if v['unknown'] else '') for v in outcomes])
            chunks=[dict(job_id=row['job_id'],agent_id=v['agent_id'],stream='stdout',sequence=0,data='x'*v['output_bytes'])
                    for v in outcomes if v['output_bytes']]
            require(row==check_fault_job(job,row['job_id'],sorted(expected),{v['agent_id']:v.get('markers') for v in outcomes},chunks,w['output_bytes']), 'fault_proof_mismatch')
            unknown_jobs+=int(count>0);unknown_assignments+=count;observed_markers+=row['marker_count']
            continue
        require(set(row) == set(('passed job_id assignments marker_count target_ids '
                                 'output_bytes_per_assignment output_sha256').split()), 'job_proof_fields')
        require(row['passed'] is True and row['job_id'] in assignments, 'job_proof_invalid')
        integer(row['assignments'], w['fanout'], w['fanout'])
        integer(row['marker_count'], w['fanout'], w['fanout'])
        require(len(row['target_ids']) == w['fanout'] and set(row['target_ids']) == assignments[row['job_id']],
                'job_proof_target_mismatch')
        integer(row['output_bytes_per_assignment'], w['output_bytes'], w['output_bytes'])
        require(row['output_sha256'] == digest, 'job_proof_output_mismatch')
    require(run['oracle'].get('jobs') == w['jobs'] and
            run['oracle'].get('assignments') == w['jobs'] * w['fanout'], 'oracle_counts_mismatch')
    operations = {}
    for sample in run['samples']:
        require(set(sample) <= set(('kind duration_seconds ok expected_error code operation http_status').split()), 'unknown_sample_fields')
        if sample['kind'] == 'http':
            op = sample.get('operation')
            require(op in ('job_create', 'job_detail', 'job_approve', 'output_page', 'agents_read', 'jobs_read'),
                    'operation_unknown')
            operations[op] = operations.get(op, 0) + 1
    for op in ('job_create', 'job_approve'):
        require(operations.get(op, 0) == w['jobs'], 'required_operations_missing')
    require(operations.get('job_detail', 0) >= w['jobs'] * 3 and
            operations.get('output_page', 0) >= w['jobs'], 'required_reads_missing')
    require(operations.get('agents_read', 0) + operations.get('jobs_read', 0) == w['api_reads'],
            'protected_reads_missing')
    require(sum(s['kind'] == 'terminal_observed' for s in run['samples']) == w['jobs'], 'terminal_samples_missing')
    warmup = run.get('warmup_samples', [])
    require(run.get('warmup_expected_requests') == sum(s.get('kind') == 'http' for s in warmup), 'warmup_request_samples_missing')
    require(all(s.get('ok') is True and s.get('code') == 'ok' and not s.get('expected_error') for s in warmup),
            'warmup_failed')
    require(sum(s.get('kind') == 'terminal_observed' for s in warmup) == w['warmup_jobs'], 'warmup_samples_missing')
    storage = run.get('storage', {})
    require(all(storage.get(k) is True for k in ('passed', 'offline', 'all_owners_reaped')), 'storage_not_drained')
    journals = storage.get('agents', {})
    require(set(journals) == set(agents), 'journal_proofs_missing')
    require(all(all(v.get(k) == 0 for k in ('reports', 'executions', 'sensitive_file_parents'))
                for v in journals.values()), 'journal_not_empty')
    total = (w['jobs'] + w['warmup_jobs']) * w['fanout']
    nonce_count=sum(v.get('nonce_lines', -1) for v in journals.values())
    if recovery:
        require(observed_markers+w['warmup_jobs']*w['fanout']<=nonce_count<=total,'fault_nonce_effect_mismatch')
        require(sum(s.get('expected_error') is True for s in run['samples'])==unknown_jobs,'fault_expected_error_count')
    else:
        require(nonce_count == total, 'nonce_effect_count_mismatch')
    controller = storage.get('controller', {})
    require(controller.get('non_success_jobs',0)==unknown_jobs,'terminal_state_changed_after_drain')
    if recovery:require(controller.get('unknown_assignments')==unknown_assignments,'unknown_state_changed_after_drain')
    idle=p['measurement'].get('idle_seconds',0)
    if idle:
        require(run.get('idle_observation',{}).get('seconds',0)>=idle and run['idle_observation'].get('connected')==w['agents'],'idle_observation_missing')
        if idle>=2*w['telemetry_seconds']:
            require(controller.get('facts_snapshots',0)>=2*w['agents'] and controller.get('metrics_snapshots',0)>=2*w['agents'],'periodic_telemetry_missing')
    require(controller.get('jobs') == w['jobs'] + w['warmup_jobs'] and
            controller.get('task_assignments') == total, 'canonical_rows_mismatch')
    require(controller.get('controller_report_inbox', -1) == controller.get('controller_report_receipts', -2) and
            controller.get('controller_report_inbox', -1) >= (total-unknown_assignments) * 3, 'receipt_coverage_mismatch')
    resources = run.get('resources', {})
    require(resources.get('failure') is None and isinstance(resources.get('samples'), list) and
            len(resources['samples']) >= 2, 'resource_samples_missing')
    budget = Budget(p['limits'])
    previous = -1.0
    for sample in resources['samples']:
        number(sample.get('elapsed_seconds'), 0, p['limits']['wall_seconds'])
        require(sample['elapsed_seconds'] > previous, 'resource_clock_invalid')
        previous = sample['elapsed_seconds']
        for field in ('rss_bytes', 'fixture_bytes', 'available_disk_bytes', 'fixture_processes'):
            integer(sample.get(field), 0, 2**63 - 1)
        number(sample.get('cpu_seconds'), 0, 2**63 - 1)
        number(sample.get('cpu_percent'), 0, 1000000)
        require(budget.check(sample) is None, 'resource_budget_exceeded')
    probes = run.get('owner_probes', [])
    require(len(probes) == w['agents'] + 1 and sum(e.get('role') == 'controller' for e in probes) == 1 and
            sum(e.get('role') == 'agent' for e in probes) == w['agents'], 'owner_probes_missing')
    require(all(e.get('failure') is None for e in probes), 'owner_probe_failed')
    if p['measurement']['log_profile'] == 'field-debug':
        require(all(e.get('samples') for e in probes), 'owner_probe_samples_missing')
    return run


def bundle(runs, profile):
    repeats = profile.to_dict()['measurement']['repeats']
    require(isinstance(runs, list) and len(runs) == repeats, 'repetitions_missing')
    for run in runs:
        validate_run(run, profile)
    require({r['run_index'] for r in runs} == set(range(repeats)), 'repetition_duplicate_or_missing')
    same = ('profile_sha256', 'experiment_sha256', 'binary_sha256', 'source_sha256', 'tool_sha256', 'metrics_version')
    require(all(all(r[k] == runs[0][k] for k in same) for r in runs), 'repetitions_incomparable')
    ordered = sorted(runs, key=lambda r: r['run_index'])
    return dict(schema=1, kind='frozen-baseline', numerical_acceptance='pending-D-008',
                identity={k: runs[0][k] for k in same}, runs=ordered,
                pooled_summary=summarize([s for r in ordered for s in r['samples']]))


def capture(path, runs, profile):
    value = bundle(runs, profile)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ContractError('baseline_exists') from None
    with os.fdopen(fd, 'wb') as stream:
        stream.write(canonical(value) + b'\n')
        stream.flush()
        os.fsync(stream.fileno())
    return value


def verify(path, profile):
    try:
        value = json.loads(Path(path).read_bytes())
    except (OSError, ValueError):
        raise ContractError('baseline_unreadable') from None
    require(value == bundle(value.get('runs'), profile), 'baseline_content_mismatch')
    return value

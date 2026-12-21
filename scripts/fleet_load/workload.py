"""Finite real Command/API workloads with disjoint Agent ownership per worker."""
import re
import threading
import time
from urllib.parse import quote
from .client import Client
from .contract import ContractError, require
from .oracle import assemble_fragments, check_job, check_fault_job


def schedule(agent_ids, fanout, jobs, seed, run_index):
    require(0 < fanout <= len(agent_ids) and len(agent_ids) == len(set(agent_ids)), 'schedule_invalid')
    groups = [agent_ids[i:i + fanout] for i in range(0, len(agent_ids) - fanout + 1, fanout)]
    workers = [dict(targets=g, job_ids=[]) for g in groups]
    for index in range(jobs):
        workers[index % len(workers)]['job_ids'].append(f'load-{seed}-{run_index}-{index}')
    return workers


def wait_for_slot(start,index,period_ms,stop,end,tolerance,clock=time.monotonic):
    """Wait for one scheduled slot; never compensate lateness with a send burst."""
    due=start+index*period_ms/1000
    require(not stop.is_set() and due<end,'paced_workload_stopped_or_expired')
    stop.wait(max(0,due-clock()))
    now=clock()
    require(not stop.is_set() and now<end,'paced_workload_stopped_or_expired')
    require(now-due<=tolerance,'paced_slot_missed')
    return now-start


def command_code(job_id, output_bytes, duration_ms):
    require(re.fullmatch(r'[a-zA-Z0-9-]{1,80}', job_id) is not None, 'marker_name_invalid')
    require(type(output_bytes) is int and 0 <= output_bytes <= 1048576 and
            type(duration_ms) is int and 0 <= duration_ms <= 60000, 'command_input_invalid')
    return ("import os,time,sys,ctypes;from pathlib import Path;"
            "parent=os.getppid();lib=ctypes.CDLL(None);"
            "result=lib.prctl(1,9,0,0,0) if sys.platform=='linux' else 0;"
            "assert result==0 and parent>1 and os.getppid()==parent;"
            f"p=Path('markers')/{job_id!r};"
            "f=p.open('ab');f.write(b'effect\\n');f.flush();os.fsync(f.fileno());f.close();"
            f"time.sleep({duration_ms}/1000);sys.stdout.buffer.write(b'x'*{output_bytes});sys.stdout.buffer.flush()")


def marker_counts(fleet, job_id):
    result = {}
    for agent, data in fleet.agents.items():
        path = data['directory'] / 'markers' / job_id
        result[agent] = len(path.read_bytes().splitlines()) if path.exists() else 0
    return result


def execute_job(fleet, client, spec, job_id, targets, samples, stop, end):
    require(not stop.is_set() and time.monotonic() < end, 'workload_stopped')
    started = time.monotonic()
    body = dict(job_id=job_id, target_agent_ids=targets,
                strategy=dict(concurrency=len(targets)), program='/usr/bin/python3',
                args=['-c', command_code(job_id, spec['workload']['output_bytes'], spec['workload']['command_duration_ms'])],
                timeout_seconds=int(spec['limits']['task_seconds']), expires_in_seconds=300,
                nonce_prefix=job_id, confirmed_high_risk=True)
    try:
        created = client.request('POST', '/api/jobs/command', body, expected=(201, 200))
    except ContractError:
        # An uncertain POST is reconciled by the SAME stable ID, never retried.
        try:
            client.request('GET', '/api/jobs/' + job_id, expected=(200, 404))
        finally:
            raise ContractError('job_create_failed_or_ambiguous_no_retry') from None
    require(created.get('job_id') == job_id and created.get('target_count') == len(targets) and
            created.get('assignment_count') == len(targets), 'job_creation_mismatch')
    require(created.get('status') == 'pending_approval' and created.get('approval_request_id'),
            'approval_gate_missing')
    before = client.request('GET', '/api/jobs/' + job_id)
    require(before.get('status') == 'pending_approval' and not any(marker_counts(fleet, job_id).values()),
            'effect_before_approval')
    client.request('POST', '/api/approvals/' + quote(created['approval_request_id'], safe='') + '/approve',
                   dict(reason='owned synthetic load rehearsal'), expected=(200,))
    recovery=spec['measurement'].get('recovery_observation_seconds',0)
    job_end = min(end, time.monotonic() + max(recovery,spec['limits']['task_seconds'] + spec['limits']['request_seconds']))
    detail=before
    while not stop.is_set() and time.monotonic() < job_end:
        detail = client.request('GET', '/api/jobs/' + job_id)
        if detail.get('status') in ('success', 'partial_success', 'failed', 'canceled', 'expired'):
            break
        stop.wait(spec['measurement']['poll_ms'] / 1000)
    else:
        samples.append(dict(kind='terminal_observed', duration_seconds=time.monotonic()-started,
                            ok=False, expected_error=False, code='deadline'))
        statuses = ('queued','dispatched','accepted','started','succeeded','failed','rejected','canceled','expired','unknown')
        if len(fleet.failure_jobs) < 32:
            fleet.failure_jobs.append(dict(job_id=job_id,
                assignments={status:sum(t.get('assignment_status')==status for t in detail.get('target_agents',[])) for status in statuses},
                markers=sum(marker_counts(fleet,job_id).values())))
        try:
            client.request('POST', '/api/jobs/' + job_id + '/cancel', {}, expected=(200,))
        finally:
            raise ContractError('terminal_observation_deadline') from None
    success=detail.get('status')=='success'
    samples.append(dict(kind='terminal_observed', duration_seconds=time.monotonic() - started,
                        ok=success, expected_error=bool(recovery and not success),
                        code='ok' if success else ('expected_fault' if recovery else 'request_failed')))
    fragments = []
    after = None
    max_bytes = spec['workload']['output_bytes'] * len(targets)
    for _ in range(max(4, max_bytes // 1024 + 4)):
        require(not stop.is_set() and time.monotonic() < end, 'output_drain_stopped_or_expired')
        path = '/api/jobs/' + job_id + '/output-page?limit=128&max_bytes=65536'
        if after:
            path += '&after=' + quote(after, safe='')
        page = client.request('GET', path)
        require(isinstance(page.get('items'), list), 'output_page_invalid')
        fragments.extend(page['items'])
        require(sum(len(x['data'].encode()) for x in fragments) <= max_bytes, 'output_budget_exceeded')
        if not page.get('has_more') and page.get('caught_up'):
            break
        require(page.get('next_after') and page['next_after'] != after, 'output_cursor_not_advancing')
        after = page['next_after']
    else:
        raise ContractError('output_drain_page_budget')
    # Fresh canonical detail after the terminal output prefix; never infer success
    # from a chunk, caught_up flag or network write.
    detail = client.request('GET', '/api/jobs/' + job_id)
    counts = marker_counts(fleet, job_id)
    require(all(n == 0 for a, n in counts.items() if a not in targets), 'effect_on_wrong_target')
    chunks = assemble_fragments(job_id, fragments, max_bytes)
    if recovery:
        return check_fault_job(detail,job_id,targets,{a:counts[a] for a in targets},chunks,spec['workload']['output_bytes'])
    return check_job(detail, job_id, targets, {a: counts[a] for a in targets}, chunks,
                     b'x' * spec['workload']['output_bytes'])


def execute(fleet, spec, run_index, samples, stop, end, results_out=None, pacing_out=None):
    """Join finite workers; all exceptions become explicit failed run evidence."""
    started=time.monotonic()
    pacing=pacing_out if pacing_out is not None else []
    workers = schedule(sorted(fleet.agents), spec['workload']['fanout'], spec['workload']['jobs'],
                       spec['measurement']['seed'], run_index)
    results = results_out if results_out is not None else []
    errors, threads, clients = [], [], []

    def client():
        value = Client(fleet.origin, fleet.ca, spec['limits']['request_seconds'], samples)
        value.token = fleet.client.token
        clients.append(value)
        fleet.clients.append(value)
        return value

    def jobs(worker):
        c = client()
        try:
            for index,job_id in enumerate(worker['job_ids']):
                period=spec['workload'].get('job_period_ms',0)
                if period:
                    elapsed=wait_for_slot(started,index,period,stop,end,spec['measurement']['poll_ms']/1000)
                    pacing.append(dict(kind='job_slot',index=index,planned_seconds=index*period/1000,actual_seconds=elapsed))
                results.append(execute_job(fleet, c, spec, job_id, worker['targets'], samples, stop, end))
        except Exception as error:
            errors.append(str(error) if isinstance(error, ContractError) else type(error).__name__)
            stop.set()
        finally:
            c.close()

    def reads(index):
        c = client()
        try:
            for i in range(index, spec['workload']['api_reads'], spec['workload']['api_readers']):
                require(not stop.is_set() and time.monotonic() < end, 'read_workload_stopped')
                c.request('GET', '/api/agents' if i % 2 == 0 else '/api/jobs')
                if i+spec['workload']['api_readers']<spec['workload']['api_reads']:
                    stop.wait(spec['workload'].get('api_think_ms',0)/1000)
        except Exception as error:
            errors.append(str(error) if isinstance(error, ContractError) else type(error).__name__)
            stop.set()
        finally:
            c.close()

    for fn, arg in [(jobs, w) for w in workers] + [(reads, i) for i in range(spec['workload']['api_readers'])]:
        thread = threading.Thread(target=fn, args=(arg,), name='fleet-load-producer', daemon=False)
        threads.append(thread)
        thread.start()
    for thread in threads:
        thread.join(timeout=max(.01, end - time.monotonic()))
    if any(t.is_alive() for t in threads):
        stop.set()
        for c in clients:
            c.connection.close()
        for thread in threads:
            thread.join(timeout=spec['limits']['request_seconds'] + 1)
        require(not any(t.is_alive() for t in threads), 'producer_join_deadline')
        errors.append('whole_workload_deadline')
    require(not errors, 'producer_failed_' + (errors[0] if errors else 'unknown'))
    require(len(results) == spec['workload']['jobs'], 'job_samples_missing')
    return results

#!/usr/bin/env python3
"""Run isolated, bounded Fleet load rehearsals; emit sanitized evidence only."""
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path
import threading
import time
from fleet_load.contract import ContractError, Profile, canonical, fingerprint, require
from fleet_load.evidence import environment, offline_audit, tool_fingerprint
from fleet_load.fixture import FleetFixture
from fleet_load.metrics import summarize
from fleet_load.observer import Observer
from fleet_load.runtime import OwnedFixture, Processes, private_write
from fleet_load.workload import execute
from fleet_load.baseline import capture, verify, validate_run
from fleet_load.acceptance import compare


def rehearse(args, profile):
    spec = profile.to_dict()
    samples = []
    report = dict(schema=1, status='failed', profile_sha256=profile.sha256,
                  binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  tool_sha256=tool_fingerprint(), metrics_version=1, run_index=args.run_index,
                  agent_kind='real', auth='personal', transport='https', samples=samples,
                  jobs=[], oracle=dict(passed=False), cleanup=dict(passed=False))
    if args.source:
        source = json.loads(args.source.read_bytes())
        require(source['binary_sha256'] == report['binary_sha256'], 'source_binary_mismatch')
        report['source_sha256'] = source['source_sha256']
    processes = None
    started = time.monotonic()
    stop = threading.Event()
    try:
        with OwnedFixture(args.root, project_sha256=source['project_sha256']) as fixture:
            report['environment'] = environment(fixture.root)
            report['experiment_sha256'] = fingerprint(dict(profile=profile.sha256, metrics_version=1,
                                                           tool=report['tool_sha256'],
                                                           environment=report['environment']['identity']))
            processes = Processes(spec['limits']['cleanup_seconds'])
            fleet = FleetFixture(fixture, processes, args.binary, spec, samples, stop,
                                 started + spec['limits']['wall_seconds'] - spec['limits']['drain_seconds'] - spec['limits']['cleanup_seconds'] - spec['limits']['request_seconds'])
            boot_observer = Observer(fleet, spec, stop).start()
            try:
                with processes:
                    try:
                        fleet.start()
                        report['real_agents'] = len(fleet.agents)
                        idle=spec['measurement'].get('idle_seconds',0)
                        if idle:
                            idle_start=time.monotonic()
                            require(not stop.wait(idle),'idle_observation_stopped')
                            values=fleet.client.request('GET','/api/agents',observe=False)
                            require(isinstance(values,list) and all(v.get('connected') for v in values) and len(values)==len(fleet.agents),'idle_session_disconnected')
                            report['idle_observation']=dict(seconds=time.monotonic()-idle_start,connected=len(values))
                        if args.mode == 'run':
                            warmup = profile.to_dict()
                            warmup['workload']['jobs'] = spec['workload']['warmup_jobs']
                            warmup['workload']['api_reads'] = 1
                            warmup['workload']['job_period_ms'] = 0
                            warmup['workload']['api_think_ms'] = 0
                            if warmup['workload']['jobs']:
                                execute(fleet, warmup, args.run_index + 1000000, report.setdefault('warmup_samples', []),
                                        stop, started + spec['limits']['wall_seconds'] - spec['limits']['cleanup_seconds'])
                            report['warmup_jobs'] = warmup['workload']['jobs']
                            report['bootstrap_resources'] = boot_observer.close()
                            require(not boot_observer.failure, 'bootstrap_resource_observation_failed')
                            report['warmup_expected_requests'] = sum(c.attempts for c in fleet.clients)
                            samples.clear()
                            observer = Observer(fleet, spec, stop).start()
                            work_started = time.monotonic()
                            try:
                                end = started + spec['limits']['wall_seconds'] - spec['limits']['drain_seconds'] - spec['limits']['cleanup_seconds'] - spec['limits']['request_seconds']
                                fleet.arm_fault(args.run_index)
                                execute(fleet, spec, args.run_index, samples, stop, end, report['jobs'],report.setdefault('pacing',[]))
                                report['workload_seconds'] = time.monotonic() - work_started
                                if fleet.relay:
                                    report['fault'] = fleet.finish_fault()
                                # Allow the exact final signed receipt to return. The
                                # subsequent OFFLINE audit must still prove zero pending.
                                report['drain'] = fleet.drain()
                            finally:
                                report['resources'] = observer.close()
                            require(not observer.failure, 'resource_observation_failed')
                            report['oracle'] = dict(passed=len(report['jobs']) == spec['workload']['jobs'],
                                                    jobs=len(report['jobs']), assignments=sum(j['assignments'] for j in report['jobs']))
                        report['status'] = 'passed'
                    finally:
                        if boot_observer.thread and boot_observer.thread.is_alive():
                            report['bootstrap_resources'] = boot_observer.close()
                        report['expected_requests'] = sum(c.attempts for c in fleet.clients) - report.get('warmup_expected_requests', 0)
                        report['setup_diagnostics'] = fleet.diagnostics()
                        if fleet.failure_jobs:
                            report['incomplete_jobs'] = fleet.failure_jobs
                        if fleet.relay:
                            report['fault'] = fleet.relay.snapshot()
                        fleet.close()
            finally:
                report['process_cleanup'] = processes.cleaned
                report['owner_probes'] = [dict(role=e['role'], samples=e['probes'], failure=e['probe_failure']) for e in processes.entries]
                if spec['measurement']['log_profile'] == 'field-debug':
                    require(all(e['probes'] and not e['probe_failure'] and
                                all(v['event'] == ('controller_store_timing' if e['role'] == 'controller' else 'agent_journal_timing')
                                    for v in e['probes']) for e in processes.entries), 'owner_probe_missing_or_invalid')
                if processes.cleaned and args.mode == 'run' and fleet.agents:
                    report['storage'] = offline_audit(fleet)
                    require(report['storage']['passed'], 'pending_reports_after_drain')
        report['cleanup'] = dict(passed=not (args.root / 'private').exists() and processes.cleaned)
    except Exception as error:
        report['status'] = 'failed'
        report['reason'] = str(error) if isinstance(error, ContractError) else type(error).__name__
        if isinstance(error,sqlite3.Error):
            categories=('attempt to write a readonly database','database is locked','no such table','no such column','unable to open database file','disk i/o error')
            report['storage_error']=dict(code=getattr(error,'sqlite_errorcode',None),
                                         category=next((c for c in categories if str(error).lower().startswith(c)),'other'))
    if processes is not None:
        report['cleanup'] = dict(passed=not (args.root / 'private').exists() and processes.cleaned)
    report['duration_seconds'] = time.monotonic() - started
    report['completed_requests'] = sum(s['kind'] == 'http' for s in samples)
    report.setdefault('expected_requests', 0)
    report['summary'] = summarize(samples)
    report['http_operations'] = {op: summarize([s for s in samples if s.get('operation') == op]).get('http', {})
                                 for op in sorted({s['operation'] for s in samples if s.get('operation')})}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('smoke', 'run', 'capture', 'verify', 'compare'))
    parser.add_argument('--root', type=Path)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--runs', type=Path, nargs='+')
    parser.add_argument('--policy', type=Path)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--before', type=Path)
    parser.add_argument('--after', type=Path)
    parser.add_argument('--result', type=Path)
    parser.add_argument('--run-index', type=int, default=0)
    args = parser.parse_args()
    profile = Profile.load(args.profile)
    if args.mode == 'compare':
        require(all((args.policy,args.reference,args.before,args.after,args.result)), 'comparison_inputs_required')
        load=lambda path:json.loads(path.read_bytes())
        result=compare(load(args.policy),load(args.reference),load(args.before),load(args.after),profile)
        private_write(args.result, canonical(result)+b'\n')
        print(json.dumps(result))
        return 0 if result['passed'] else 1
    if args.mode in ('capture', 'verify'):
        require(args.baseline is not None, 'baseline_path_required')
        if args.mode == 'capture':
            require(args.runs and args.binary and args.source, 'capture_inputs_required')
            runs = [json.loads(p.read_bytes()) for p in args.runs]
            source = json.loads(args.source.read_bytes())
            binary_hash = hashlib.sha256(args.binary.read_bytes()).hexdigest()
            require(all(r['binary_sha256'] == binary_hash == source['binary_sha256'] and
                        r['source_sha256'] == source['source_sha256'] for r in runs), 'capture_build_mismatch')
            value = capture(args.baseline, runs, profile)
        else:
            value = verify(args.baseline, profile)
        print(json.dumps(dict(evidence_valid=True, numerical_acceptance=value['numerical_acceptance'],
                              repetitions=len(value['runs']), summary=value['pooled_summary'])))
        return 0
    require(args.root is not None and args.binary is not None and args.source is not None, 'runtime_inputs_required')
    require(0 <= args.run_index < profile.to_dict()['measurement']['repeats'], 'run_index_invalid')
    report = rehearse(args, profile)
    if args.mode == 'run' and report['status'] == 'passed':
        try:
            validate_run(report, profile)
        except ContractError as error:
            report['status'] = 'failed'
            report['reason'] = str(error)
    index = 1
    while (args.root / ('%s-%04d.json' % (args.mode, index))).exists():
        index += 1
    path = args.root / ('%s-%04d.json' % (args.mode, index))
    private_write(path, canonical(report) + b'\n')
    print(json.dumps(dict(status=report['status'], reason=report.get('reason'), report=path.name,
                          real_agents=report.get('real_agents'), jobs=len(report['jobs']), summary=report['summary'],
                          cleanup=report['cleanup'], storage=report.get('storage')), sort_keys=True))
    return 0 if report['status'] == 'passed' and report['cleanup']['passed'] else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ContractError, OSError, ValueError) as error:
        print(json.dumps(dict(status='failed', reason=str(error) if isinstance(error, ContractError) else type(error).__name__)))
        raise SystemExit(1)

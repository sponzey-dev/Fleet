"""Immutable experiment inputs and fail-closed, non-overwriting evidence files.

This tooling owns evidence validation, not Fleet's execution state. Numerical
performance acceptance remains a separate, user-confirmed baseline policy.
"""
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re


class ContractError(ValueError):
    """A sanitized experiment rejection; never includes supplied payloads."""


def require(condition, code):
    if not condition:
        raise ContractError(code)


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    except (ValueError, TypeError):
        raise ContractError('non_json_value') from None


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def keys(value, expected):
    require(isinstance(value, dict) and set(value) == set(expected.split()), 'fields_mismatch')


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, 'integer_out_of_bounds')


def number(value, low, high):
    require(type(value) in (int, float) and math.isfinite(value) and low <= value <= high,
            'number_out_of_bounds')


@dataclass(frozen=True)
class Profile:
    """Validated canonical JSON; callers get copies, never mutable shared input."""
    _json: bytes

    @classmethod
    def parse(cls, spec):
        keys(spec, 'schema name topology workload measurement limits')
        require(type(spec['schema']) is int and spec['schema'] == 1, 'profile_schema')
        require(isinstance(spec['name'], str) and re.fullmatch(r'[a-z][a-z0-9-]{0,63}', spec['name']),
                'profile_name')
        t, w, m, b = (spec[k] for k in ('topology', 'workload', 'measurement', 'limits'))
        keys(t, 'hosts agent_kind build transport store placement')
        integer(t['hosts'], 1, 1)
        for key, value in dict(agent_kind='real', build='release', transport='https',
                               store='sqlite', placement='same-linux-vm').items():
            require(t[key] == value, 'unsupported_topology')
        keys(w, 'agents jobs fanout active_per_agent output_bytes command_duration_ms telemetry_seconds api_readers api_reads warmup_jobs'+''.join(' '+k for k in ('job_period_ms','api_think_ms') if k in w))
        for key in ('job_period_ms','api_think_ms'):
            if key in w:integer(w[key],0,3600000)
        integer(w['agents'], 1, 1000)
        integer(w['jobs'], 1, 100000)
        integer(w['fanout'], 1, w['agents'])
        integer(w['active_per_agent'], 1, 1)
        integer(w['output_bytes'], 0, 1048576)
        integer(w['command_duration_ms'], 0, 60000)
        integer(w['telemetry_seconds'], 1, 3600)
        integer(w['api_readers'], 1, 32)
        integer(w['api_reads'], 1, 1000000)
        integer(w['warmup_jobs'], 0, 1000)
        keys(m, 'repeats poll_ms sample_ms seed initial_data fault log_profile'+''.join(' '+k for k in ('min_workload_seconds','idle_seconds','fault_seconds','recovery_observation_seconds') if k in m))
        for key in ('min_workload_seconds','idle_seconds'):
            if key in m:number(m[key],0,86400)
        require(m['log_profile'] in ('product', 'field-debug'), 'log_profile')
        integer(m['repeats'], 1, 30)
        integer(m['poll_ms'], 10, 10000)
        integer(m['sample_ms'], 50, 10000)
        integer(m['seed'], 0, 2 ** 32 - 1)
        require(m['initial_data'] == 'clean', 'unsupported_initial_data')
        require(m['fault'] in ('none','disconnect-one','reconnect-all','pause-downstream'), 'unsupported_fault')
        if m['fault'] == 'none':
            require('fault_seconds' not in m, 'unexpected_fault_duration')
        else:
            number(m.get('fault_seconds'), .1, 10)
        if 'recovery_observation_seconds' in m:
            require(m['fault'] in ('disconnect-one','reconnect-all'),'recovery_only_disconnect')
            number(m['recovery_observation_seconds'], 370, 600)
        keys(b, 'wall_seconds request_seconds task_seconds drain_seconds cleanup_seconds rss_bytes fixture_bytes min_disk_free_bytes max_processes cpu_percent cpu_over_limit_samples')
        for k in ('wall_seconds', 'request_seconds', 'task_seconds', 'drain_seconds', 'cleanup_seconds'):
            number(b[k], 0.1, 86400)
        require(b['wall_seconds'] >= b['task_seconds'] + b['drain_seconds'] + b['cleanup_seconds'], 'deadline_order')
        integer(b['task_seconds'], 1, 86400)
        require(b['request_seconds'] <= b['task_seconds'], 'request_deadline_order')
        require(m.get('min_workload_seconds',0)+b['drain_seconds']+b['cleanup_seconds']+b['request_seconds']<b['wall_seconds'],'soak_exceeds_deadline')
        require(w['command_duration_ms'] < b['task_seconds'] * 1000, 'command_exceeds_deadline')
        for k in ('rss_bytes', 'fixture_bytes', 'min_disk_free_bytes'):
            integer(b[k], 1, 2 ** 50)
        integer(b['max_processes'], w['agents'] + 4, 4096)
        number(b['cpu_percent'], 1, 100000)
        integer(b['cpu_over_limit_samples'], 1, 10000)
        return cls(canonical(spec))

    @property
    def sha256(self):
        return hashlib.sha256(self._json).hexdigest()

    def to_dict(self):
        return json.loads(self._json)

    @classmethod
    def load(cls, path):
        try:
            return cls.parse(json.loads(Path(path).read_bytes()))
        except (OSError, json.JSONDecodeError):
            raise ContractError('profile_unreadable') from None


def validate_report(report, profile, experiment_sha256):
    """Reject missing observations and success claims inconsistent with evidence.

    Failed/incomplete runs must still be saved as evidence, but cannot be captured
    as a passing baseline. Full execution truth is supplied by the separate oracle.
    """
    required = set(('schema profile_sha256 experiment_sha256 source_sha256 binary_sha256 '
                    'tool_sha256 metrics_version run_index status expected_requests '
                    'completed_requests samples oracle cleanup').split())
    require(isinstance(report, dict) and required <= set(report), 'report_fields_missing')
    require(report['schema'] == 1 and report['metrics_version'] == 1, 'report_schema')
    for key in ('profile_sha256', 'experiment_sha256', 'source_sha256', 'binary_sha256', 'tool_sha256'):
        require(isinstance(report[key], str) and re.fullmatch('[0-9a-f]{64}', report[key]), 'invalid_fingerprint')
    require(report['profile_sha256'] == profile.sha256, 'profile_mismatch')
    require(report['experiment_sha256'] == experiment_sha256, 'experiment_mismatch')
    integer(report['run_index'], 0, profile.to_dict()['measurement']['repeats'] - 1)
    require(report['status'] == 'passed', 'run_not_passed')
    integer(report['expected_requests'], 1, 10000000)
    integer(report['completed_requests'], 1, 10000000)
    require(report['expected_requests'] == report['completed_requests'], 'requests_missing')
    samples = report['samples']
    require(isinstance(samples, list), 'samples_missing')
    http = 0
    for sample in samples:
        require(isinstance(sample, dict), 'sample_invalid')
        require(set(('kind duration_seconds ok expected_error code').split()) <= set(sample), 'sample_fields_missing')
        require(sample['kind'] in ('http', 'terminal_observed'), 'sample_kind')
        number(sample['duration_seconds'], 0, 86400)
        require(type(sample['ok']) is bool and type(sample['expected_error']) is bool, 'sample_boolean')
        require(sample['code'] in ('ok', 'expected_fault', 'request_failed', 'deadline'), 'sample_code')
        expected_fault = (profile.to_dict()['measurement'].get('recovery_observation_seconds') and
                          sample['kind']=='terminal_observed' and not sample['ok'] and
                          sample['expected_error'] and sample['code']=='expected_fault')
        require((sample['ok'] and sample['code'] == 'ok' and not sample['expected_error']) or expected_fault,
                'normal_sample_failed')
        if sample['kind'] == 'http':
            http += 1
    require(http == report['completed_requests'], 'samples_missing')
    require(isinstance(report['oracle'], dict) and report['oracle'].get('passed') is True, 'oracle_failed')
    require(isinstance(report['cleanup'], dict) and report['cleanup'].get('passed') is True, 'cleanup_failed')
    return report

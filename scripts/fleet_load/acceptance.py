"""The user-confirmed D-008 experiment policy, separate from product settings.

The original baseline remains immutable. A later tool-only rehearsal may establish
an exact before/after pair, but cannot weaken the original numerical ceilings.
"""
import hashlib
import statistics
from .baseline import bundle
from .contract import canonical, fingerprint, require
from .metrics import summarize


def primary_values(value):
    return [r['summary']['terminal_observed']['p95_seconds'] for r in value['runs']]


def api_values(value):
    ops={s['operation'] for r in value['runs'] for s in r['samples'] if s.get('operation')}
    return {op:[summarize([s for s in r['samples'] if s.get('operation')==op])['http']['p95_seconds']
                for r in value['runs']] for op in sorted(ops)}


def make_policy(reference, profile, confirmed=False):
    """Materialize only the specific user-confirmed experiment, never a default SLA."""
    require(confirmed is True, 'policy_not_confirmed')
    require(reference==bundle(reference.get('runs'),profile), 'reference_invalid')
    w=profile.to_dict()['workload']
    require((w['agents'],w['jobs'],w['fanout'],w['output_bytes'],w['api_readers'])==(16,200,4,4096,2),
            'D008_workload_mismatch')
    require(profile.to_dict()['measurement']['repeats']==3,'D008_repetitions_mismatch')
    primary=primary_values(reference)
    return dict(schema=1,decision='D-008',confirmed=True,confirmed_on='2026-10-29',
                reference_sha256=hashlib.sha256(canonical(reference)+b'\n').hexdigest(),
                representative_profile_sha256=profile.sha256,
                environment_sha256=fingerprint(reference['runs'][0]['environment']['identity']),
                soak=dict(agents=16,jobs=164,fanout=4,job_period_ms=15000,api_readers=2,
                          api_reads=1202,api_think_ms=1000,min_workload_seconds=600),
                criteria=dict(primary='median-of-repetition-terminal-observed-p95',minimum_improvement=.2,
                              primary_median_ceiling_seconds=statistics.median(primary)*.8,
                              primary_worst_strict_ceiling_seconds=min(primary),api_regression=.1,
                              api_p95_ceilings_seconds={op:max(values)*1.1 for op,values in api_values(reference).items()},
                              rss_bytes=1610612736,normal_errors=0))


def validate_policy(policy, reference, profile):
    require(isinstance(policy,dict) and policy.get('confirmed') is True, 'policy_missing_or_unconfirmed')
    require(policy==make_policy(reference,profile,confirmed=True), 'policy_mismatch_or_weakened')
    return policy


def compare(policy, reference, before, after, profile):
    """Validate exact paired conditions and return all pass/fail numbers together."""
    validate_policy(policy,reference,profile)
    require(before==bundle(before.get('runs'),profile) and after==bundle(after.get('runs'),profile),
            'comparison_bundle_invalid')
    for key in ('profile_sha256','experiment_sha256','tool_sha256','metrics_version'):
        require(before['identity'][key]==after['identity'][key], 'comparison_incomparable')
    expected_env=reference['runs'][0]['environment']['identity']
    require(all(r['environment']['identity']==expected_env for b in (before,after) for r in b['runs']),
            'comparison_environment_mismatch')
    require(before['identity']['source_sha256']!=after['identity']['source_sha256'] and
            before['identity']['binary_sha256']!=after['identity']['binary_sha256'],'no_product_change')
    c=policy['criteria'];bp=primary_values(before);ap=primary_values(after)
    median_cap=min(c['primary_median_ceiling_seconds'], statistics.median(bp)*(1-c['minimum_improvement']))
    worst_cap=min(c['primary_worst_strict_ceiling_seconds'],min(bp))
    checks=[dict(name='primary_median',actual_seconds=statistics.median(ap),ceiling_seconds=median_cap,
                 passed=statistics.median(ap)<=median_cap),
            dict(name='primary_worst_nonoverlap',actual_seconds=max(ap),strict_ceiling_seconds=worst_cap,
                 passed=max(ap)<worst_cap)]
    before_api=api_values(before);after_api=api_values(after)
    require(set(before_api)==set(after_api)==set(c['api_p95_ceilings_seconds']),'api_population_mismatch')
    for op,values in after_api.items():
        ceiling=min(c['api_p95_ceilings_seconds'][op],max(before_api[op])*(1+c['api_regression']))
        checks.append(dict(name=op+'_p95',actual_seconds=max(values),ceiling_seconds=ceiling,
                           passed=max(values)<=ceiling))
    rss=max(s['rss_bytes'] for r in after['runs'] for s in r['resources']['samples'])
    checks.append(dict(name='rss',actual_bytes=rss,ceiling_bytes=c['rss_bytes'],passed=rss<=c['rss_bytes']))
    return dict(schema=1,decision='D-008',passed=all(check['passed'] for check in checks),checks=checks,
                reference_sha256=policy['reference_sha256'],before_identity=before['identity'],after_identity=after['identity'])

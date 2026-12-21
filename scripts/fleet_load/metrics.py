"""Nearest-rank client observations; errors remain in the denominator."""
import math
from .contract import require, number


def summarize(samples):
    groups = {}
    for sample in samples:
        number(sample['duration_seconds'], 0, 86400)
        require(type(sample['ok']) is bool and type(sample['expected_error']) is bool, 'sample_boolean')
        groups.setdefault(sample['kind'], []).append(sample)
    result = {}
    for kind, rows in groups.items():
        values = sorted(row['duration_seconds'] for row in rows)
        errors = sum(not row['ok'] for row in rows)
        result[kind] = dict(count=len(rows), errors=errors,
                            expected_errors=sum(not row['ok'] and row['expected_error'] for row in rows),
                            error_rate=errors / len(rows), min_seconds=values[0], max_seconds=values[-1],
                            p50_seconds=values[math.ceil(.5 * len(rows)) - 1],
                            p95_seconds=values[math.ceil(.95 * len(rows)) - 1],
                            p99_seconds=values[math.ceil(.99 * len(rows)) - 1])
    return result

"""Versioned numeric-only owner observations; never retain diagnostic text."""
import re
from .contract import ContractError, require

FIELDS = {
    'controller_store_timing': set('wait_us hold_us'.split()),
    'agent_journal_timing': set(('requests request_bytes request_high_water request_bytes_high_water '
                                'submitted started completed failed busy worker_wait_us worker_max_wait_us '
                                'worker_work_us worker_max_work_us pending_reports pending_reports_high_water '
                                'pending_acknowledgements pending_acknowledgements_high_water pending_scan').split()),
}
ANSI = re.compile(r'\x1b\[[0-9;]*m')
EVENT = re.compile(r'(?:^| )fleet::load: (controller_store_timing|agent_journal_timing)(?: |$)')


def parse_probe(line):
    line = ANSI.sub('', line)
    if 'fleet::load: agent_journal_timing_unavailable' in line:
        raise ContractError('owner_probe_unavailable')
    match = EVENT.search(line)
    if not match:
        return None
    event = match.group(1)
    fields = {}
    for word in line[match.end():].split():
        pair = word.split('=', 1)
        require(len(pair) == 2 and pair[0] in FIELDS[event] and pair[0] not in fields and
                re.fullmatch(r'0|[1-9][0-9]*', pair[1]), 'owner_probe_invalid')
        value = int(pair[1])
        require(value <= 2 ** 64 - 1, 'owner_probe_overflow')
        fields[pair[0]] = value
    require(set(fields) == FIELDS[event], 'owner_probe_fields_mismatch')
    return dict(event=event, **fields)

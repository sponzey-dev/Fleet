"""Cross-check actual canonical state and fixture effects without retaining output.

A terminal Job alone is insufficient. Every expected Assignment, marker and
stored output prefix must match. This module never writes product state.
"""
import hashlib
from .contract import require


def check_job(job, job_id, expected_targets, marker_counts, chunks, expected_bytes):
    expected = set(expected_targets)
    require(len(expected) == len(expected_targets) and expected, 'expected_targets_invalid')
    require(job.get('id') == job_id, 'job_owner_mismatch')
    require(job.get('status') == 'success', 'job_not_succeeded')
    require(job.get('target_count') == len(expected), 'target_count_mismatch')
    require(len(job.get('target_agent_ids', [])) == len(expected) and
            set(job['target_agent_ids']) == expected, 'target_snapshot_mismatch')
    targets = job.get('target_agents', [])
    require(len(targets) == len(expected) and {a.get('agent_id') for a in targets} == expected,
            'assignment_targets_mismatch')
    require(all(a.get('assignment_status') == 'succeeded' and not a.get('last_error') for a in targets),
            'assignment_not_succeeded')
    require(set(marker_counts) == expected and
            all(type(n) is int and n == 1 for n in marker_counts.values()), 'effect_count_mismatch')
    output = {a: [] for a in expected}
    for chunk in chunks:
        require(chunk.get('job_id') == job_id and chunk.get('agent_id') in expected, 'output_owner_mismatch')
        require(chunk.get('stream') == 'stdout', 'unexpected_stream')
        require(type(chunk.get('sequence')) is int and chunk['sequence'] >= 0 and
                isinstance(chunk.get('data'), str), 'invalid_output_chunk')
        output[chunk['agent_id']].append(chunk)
    for rows in output.values():
        rows.sort(key=lambda row: row['sequence'])
        require([r['sequence'] for r in rows] == list(range(len(rows))), 'output_sequence_gap_or_duplicate')
        require(''.join(r['data'] for r in rows).encode() == expected_bytes, 'output_bytes_mismatch')
    return dict(passed=True, job_id=job_id, assignments=len(expected), target_ids=sorted(expected), marker_count=sum(marker_counts.values()),
                output_bytes_per_assignment=len(expected_bytes), output_sha256=hashlib.sha256(expected_bytes).hexdigest())


def assemble_fragments(job_id, fragments, max_bytes):
    """Reassemble a bounded frozen output prefix, rejecting gaps and duplicates."""
    import re
    groups = {}
    total = 0
    for item in fragments:
        values = {}
        for key in ('chunk_key', 'sequence', 'offset_bytes', 'total_bytes'):
            text = item.get(key)
            require(isinstance(text, str) and re.fullmatch(r'0|[1-9][0-9]*', text), 'fragment_position_invalid')
            values[key] = int(text)
            require(values[key] <= 2 ** 63 - 1, 'fragment_position_invalid')
        require(values['chunk_key'] > 0 and isinstance(item.get('data'), str), 'fragment_invalid')
        size = len(item['data'].encode())
        total += size
        require(total <= max_bytes, 'output_budget_exceeded')
        key = values['chunk_key']
        owner = (item.get('agent_id'), item.get('stream'), values['sequence'])
        row = groups.get(key)
        if row is None:
            require(values['offset_bytes'] == 0, 'fragment_initial_gap')
            row = dict(owner=owner, total=values['total_bytes'], body='', offset=0, complete=False)
            groups[key] = row
        require(not row['complete'] and row['owner'] == owner and row['total'] == values['total_bytes'] and
                row['offset'] == values['offset_bytes'], 'fragment_gap_or_conflict')
        require(size > 0 or row['total'] == 0, 'empty_partial_fragment')
        row['offset'] += size
        require(row['offset'] <= row['total'], 'fragment_overflow')
        row['body'] += item['data']
        row['complete'] = row['offset'] == row['total']
    require(all(row['complete'] for row in groups.values()), 'fragment_prefix_incomplete')
    return [dict(job_id=job_id, agent_id=row['owner'][0], stream=row['owner'][1],
                 sequence=row['owner'][2], data=row['body']) for row in groups.values()]


def check_fault_job(job, job_id, expected_targets, marker_counts, chunks, output_bytes):
    """Validate the existing G2 unknown-outcome contract after lost dispatch.

    Unknown is an expected fault disposition, never success. Host effects remain
    at most one; known success still requires complete exact output. Unknown
    output may be a contiguous synthetic prefix, with no invented missing bytes.
    """
    expected=set(expected_targets)
    require(job.get('id')==job_id and job.get('target_count')==len(expected) and
            len(job.get('target_agent_ids',[]))==len(expected) and set(job['target_agent_ids'])==expected,
            'fault_target_mismatch')
    targets=job.get('target_agents',[])
    require(len(targets)==len(expected) and {t.get('agent_id') for t in targets}==expected and
            set(marker_counts)==expected, 'fault_assignment_mismatch')
    output={agent:[] for agent in expected}
    for chunk in chunks:
        require(chunk.get('job_id')==job_id and chunk.get('agent_id') in expected and
                chunk.get('stream')=='stdout' and type(chunk.get('sequence')) is int and
                chunk['sequence']>=0 and isinstance(chunk.get('data'),str), 'fault_output_owner')
        output[chunk['agent_id']].append(chunk)
    outcomes=[]
    for target in targets:
        agent=target['agent_id'];status=target.get('assignment_status');marker=marker_counts[agent]
        require(type(marker) is int and 0<=marker<=1,'fault_duplicate_effect')
        unknown=status=='failed' and target.get('last_error')=='execution_outcome_unknown'
        require(unknown or (status=='succeeded' and not target.get('last_error')), 'fault_unexpected_terminal')
        rows=sorted(output[agent],key=lambda v:v['sequence'])
        require([r['sequence'] for r in rows]==list(range(len(rows))),'fault_output_gap')
        body=''.join(r['data'] for r in rows).encode()
        require(len(body)<=output_bytes and body==b'x'*len(body),'fault_output_invalid')
        if not unknown:require(marker==1 and len(body)==output_bytes,'fault_success_incomplete')
        if marker==0:require(not body,'fault_output_without_effect')
        outcomes.append(dict(agent_id=agent,unknown=unknown,markers=marker,output_bytes=len(body),
                             output_sha256=hashlib.sha256(body).hexdigest()))
    count=sum(v['unknown'] for v in outcomes)
    expected_status='success' if count==0 else ('failed' if count==len(outcomes) else 'partial_success')
    require(job.get('status')==expected_status,'fault_aggregate_mismatch')
    return dict(passed=True,job_id=job_id,assignments=len(expected),target_ids=sorted(expected),
                marker_count=sum(marker_counts.values()),unknown_assignments=count,fault_outcomes=outcomes)

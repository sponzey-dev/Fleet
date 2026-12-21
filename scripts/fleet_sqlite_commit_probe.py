#!/usr/bin/env python3
"""Compare rollback/WAL FULL commits in a leased disposable load root.

No Fleet DB is opened. This diagnostic is not the D-008 workload or acceptance.
Each commit inserts one 4KiB synthetic row; every mode/repetition is reopened and
checked before the private fixture is removed. Existing/foreign roots fail closed.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from fleet_load.contract import canonical, require
from fleet_load.runtime import OwnedFixture, private_write


def measure(root, project_sha256, commits=100):
    require(type(commits) is int and 10<=commits<=10000,'probe_commits_invalid')
    runs=[]
    with OwnedFixture(root,project_sha256=project_sha256) as fixture:
        for repetition in range(3):
            for mode in (('delete','wal') if repetition%2==0 else ('wal','delete')):
                path=fixture.private/'commit-probe.sqlite3'
                db=sqlite3.connect(path)
                try:
                    actual=db.execute('PRAGMA journal_mode='+mode).fetchone()[0]
                    db.execute('PRAGMA synchronous=FULL')
                    require(actual==mode and db.execute('PRAGMA synchronous').fetchone()[0]==2,'probe_durability_mismatch')
                    db.execute('CREATE TABLE probe(id INTEGER PRIMARY KEY, body BLOB NOT NULL)');db.commit()
                    samples=[];cpu=time.process_time();started=time.monotonic()
                    for index in range(commits):
                        tick=time.monotonic()
                        db.execute('INSERT INTO probe VALUES (?,?)',(index,b'x'*4096));db.commit()
                        samples.append(time.monotonic()-tick)
                    elapsed=time.monotonic()-started;cpu=time.process_time()-cpu
                finally:db.close()
                with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as check:
                    require(check.execute('SELECT COUNT(*),SUM(length(body)) FROM probe').fetchone()==(commits,commits*4096),'probe_reopen_mismatch')
                runs.append(dict(mode=mode,repetition=repetition,commits=commits,synchronous=2,
                                 seconds=elapsed,cpu_seconds=cpu,commit_seconds=samples,reopen_passed=True))
                # SQLite builds may retain quiescent sidecars. All handles are
                # closed; delete only this invocation's exact disposable files.
                for owned in (path,Path(str(path)+'-wal'),Path(str(path)+'-shm'),Path(str(path)+'-journal')):
                    if owned.exists():owned.unlink()
                require(not any(fixture.private.iterdir()),'probe_sidecar_remaining')
    return dict(schema=1,kind='isolated-sqlite-commit-diagnostic',sqlite=sqlite3.sqlite_version,runs=runs,
                cleanup=dict(passed=not (root/'private').exists()),performance_acceptance=False)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True);parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--result',type=Path,required=True)
    args=parser.parse_args()
    source=json.loads(args.source.read_bytes())
    result=measure(args.root,source['project_sha256'])
    private_write(args.result,canonical(result)+b'\n')
    print(json.dumps(dict(cleanup=result['cleanup'],runs=[{k:v for k,v in r.items() if k!='commit_seconds'} for r in result['runs']])))

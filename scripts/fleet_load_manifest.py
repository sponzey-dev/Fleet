#!/usr/bin/env python3
"""Record public build inputs for an already-built official Fleet binary.

Run immediately after the documented build. This records provenance, not proof
that an arbitrary executable was produced from those inputs. No credential/env
file or source body is emitted; the output is exclusively created, never replaced.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from fleet_load.contract import ContractError, canonical, fingerprint, require
from fleet_load.runtime import private_write


def manifest(project, binary, rustc, build):
    project=project.resolve();binary=binary.resolve()
    require(binary.is_file() and binary.is_relative_to(project/'target'),'official_binary_required')
    require(isinstance(build,list) and build and all(isinstance(v,str) for v in build),'build_argv_required')
    paths=['Cargo.toml','Cargo.lock','crates','web-admin','docs/openapi.json','docs/swagger-ui.html']
    names=subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z','--']+paths,cwd=project).decode().split('\0')
    files={}
    for name in sorted(set(names)-{''}):
        if name.startswith('web-admin/') and Path(name).suffix=='.md':continue
        path=project/name
        require(path.is_file() and not path.is_symlink(),'build_input_missing_or_symlink')
        files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    version=subprocess.check_output([str(rustc),'--version'],timeout=10,text=True).strip()
    require(version.startswith('rustc '),'rustc_version_unavailable')
    diff=subprocess.check_output(['git','diff','HEAD','--binary','--']+paths,cwd=project)
    return dict(head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=project,text=True).strip(),
                files=files,source_sha256=fingerprint(files),dirty_diff_sha256=hashlib.sha256(diff).hexdigest(),
                build=build,rustc=version.split()[1],binary=str(binary.relative_to(project)),
                binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),binary_bytes=binary.stat().st_size,
                project_sha256=hashlib.sha256(str(project).encode()).hexdigest())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',type=Path,default=Path.cwd());parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--rustc',type=Path,required=True);parser.add_argument('--build-command',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();value=manifest(args.project,args.binary,args.rustc,json.loads(args.build_command))
    private_write(args.output,canonical(value)+b'\n')
    print(json.dumps({key:value[key] for key in ('source_sha256','binary_sha256','binary_bytes')}))


if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps(dict(status='failed',reason=str(error) if isinstance(error,ContractError) else type(error).__name__)))
        raise SystemExit(1)

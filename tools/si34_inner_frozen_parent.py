"""Readmit one completed capture using its unchanged, exact frozen validator.

There is no arbitrary interpreter/module/capture option. The old source,
request, raw outputs, source stat and audit are fully rechecked by 44417ab.
This adapter does not retag its execution as belonging to the new reader.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from prepare_si34_inner_inventory import ROOT,pin,checked,require
from si34_inner_audit import fixed_environment
from si34_inner_process_group import group_rss,stop_group

WORKSPACE=ROOT.parent
OLD_ROOT=WORKSPACE/'phoe-inner-inventory-fix2'
OLD_BASE=WORKSPACE/'recovery/standard-r6-inner-inventory-fixed-r2/prepared'
REQUEST=OLD_BASE/'REQUEST.json'
RESULT=OLD_BASE/'execution/RESULT.json'
REQUEST_SHA='0433d7f1b291ece143e5d22dffbb7cc819ae49af74e913c393d62c1851e19341'
RESULT_SHA='8e429f03e0ba3e19a52bee6867dd1cc67bd8f607362cbc74b6f5cdca7e3408dc'
OLD_NAMES=(
 'src/resident/physical_probe.S','src/resident/physical_container_entry.S','src/resident/physical_probe.ld','src/resident/physical_container_export.c',
 'src/resident/physical_inventory.c','tools/prepare_si34_inner_inventory.py','tools/si34_inner_admission.py',
 'tools/si34_inner_audit.py','tools/si34_inner_inventory_capture.py','tools/run_si34_inner_capture.py',
 'tools/prepare_si34_inner_rel.py','tools/run_si34_inner_rel.py','tools/si34_inner_rel_worker.py',
 'tools/si34_inner_rel_inventory.py','tools/si34_inner_readonly_backend.py','tools/report_si34_inner_inventory.py',
 'tools/si34_manage.py','tools/lean/resource_profiles.py','legacy/CM24/source/boot/tools/resource_payload.py',
 'src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h','tools/pnst_file.c')


def parent_inputs(path):
    require(Path(path).absolute()==RESULT,'only the exact completed frozen capture is admitted')
    rp=pin(RESULT);qp=pin(REQUEST)
    require(rp['sha256']==RESULT_SHA and qp['sha256']==REQUEST_SHA,'frozen capture/request identity differs')
    request=json.loads(REQUEST.read_text());record=json.loads(RESULT.read_text())
    require(record['request']==qp and record['passed']is True,'original completed capture required')
    expected=[pin(OLD_ROOT/name)for name in OLD_NAMES]
    require(request['sources']==expected and len(expected)==22,'all 22 frozen sources must remain exact')
    return request,record,rp,qp,expected


def validator_command():
    # Literal bootstrap and paths, no caller-provided Python source/module.
    script=('import json,sys; sys.path.insert(0,'+repr(str(OLD_ROOT/'tools'))+'); '
        'from run_si34_inner_capture import validate_completed_capture; '
        'r,o,v=validate_completed_capture('+repr(str(RESULT))+'); '
        'print(json.dumps({"request":r,"execution_directory":str(o),"receipt":v},sort_keys=True))')
    return [sys.executable,'-c',script]


def validate_parent(path,*,inside_monitored_worker=False):
    require(sys.flags.optimize==0,'optimized Python forbidden')
    request,record,rp,qp,sources=parent_inputs(path)
    if inside_monitored_worker:
        require(os.getpgrp()==os.getpid(),'worker must own the monitored process group')
    command=validator_command();environment=fixed_environment();proc=None;start=time.monotonic()
    # The established disk gates concern the workspace volume. Keep the small
    # validator output there as well, rather than measuring a separate /tmpfs.
    with tempfile.TemporaryDirectory(prefix='frozen-inner-parent-',dir=WORKSPACE/'recovery')as temporary:
        temporary=Path(temporary)
        try:
            with (temporary/'stdout').open('xb')as stdout,(temporary/'stderr').open('xb')as stderr:
                proc=subprocess.Popen(command,env=environment,stdout=stdout,stderr=stderr,
                                      start_new_session=not inside_monitored_worker)
                while True:
                    pgid=os.getpgrp()if inside_monitored_worker else proc.pid
                    require(group_rss(pgid)<=768*1024,'parent validator process group RSS bound')
                    require(time.monotonic()-start<=60,'parent validator host deadline')
                    require(shutil.disk_usage(temporary).free>=1050*1024**2,'parent validator disk window')
                    require(sum(p.stat().st_size for p in temporary.iterdir())<=1<<20,
                            'parent validator output bound')
                    if proc.poll()is not None:break
                    time.sleep(.1)
                require(proc.wait(timeout=3)==0,'frozen parent validator rejected capture')
            stdout=(temporary/'stdout').read_bytes();stderr=(temporary/'stderr').read_bytes()
            require(not stderr,'unexpected frozen validator stderr')
            value=json.loads(stdout)
            require(value==dict(request=request,execution_directory=str(RESULT.parent),receipt=record),
                    'full frozen validator result differs')
        finally:
            if proc is not None:
                if inside_monitored_worker:
                    # This child inherits the worker-owned group. The outer
                    # monitor always terminates that entire group, including
                    # grandchildren, on either success or failure.
                    if proc.poll()is None:proc.kill()
                    proc.wait(timeout=3)
                else:stop_group(proc)
    require(parent_inputs(path)==(request,record,rp,qp,sources),'frozen parent changed during readmission')
    import hashlib
    contract=dict(schema='si34-exact-frozen-capture-parent/1',source_commit='44417abcc0dcb8ce96bbe25ba484081e54255159',
        request=qp,result=rp,sources=sources,validator=pin(OLD_ROOT/'tools/run_si34_inner_capture.py'),
        command=command,environment=environment,full_original_validator_reexecuted=True,
        source_stat_and_complete_output_closure_rechecked=True,old_execution_relabelled=False,
        original_capture_unchanged=True,validator_returncode=0,
        validator_stdout=dict(bytes=len(stdout),sha256=hashlib.sha256(stdout).hexdigest()),
        validator_stderr=dict(bytes=0,sha256=hashlib.sha256(b'').hexdigest()))
    return request,RESULT.parent,record,contract

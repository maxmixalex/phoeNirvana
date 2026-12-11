"""Fake process controls only; no ARM/model process is launched."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_inner_process_group as group
import run_si34_inner_rel as rel
from si34_inner_audit import fixed_environment


class Process:
    pid=123456789
    returncode=0
    def __init__(self):self.waits=[]
    def poll(self):return self.returncode
    def wait(self,timeout=None):self.waits.append(timeout);return self.returncode


class GroupControls(unittest.TestCase):
    def test_group_RSS_includes_children_and_ignores_other_groups(self):
        with tempfile.TemporaryDirectory()as temp:
            paths=[]
            for n,pgrp,rss in [(1,100,20),(2,100,50),(3,200,1000)]:
                p=Path(temp)/str(n);p.mkdir();paths.append(p)
                (p/'stat').write_text(f'{n} (name with spaces) S 999 {pgrp} 100 0 0\n')
                (p/'status').write_text(f'VmRSS:\t{rss} kB\n')
            with patch.object(Path,'glob',return_value=paths):self.assertEqual(group.group_rss(100),70)
            (paths[0]/'status').unlink()
            with patch.object(Path,'glob',return_value=paths):self.assertEqual(group.group_rss(100),50)

    def test_normal_dead_leader_still_terminates_group_and_reaps(self):
        process=Process()
        with patch.object(group.os,'killpg')as kill:group.stop_group(process)
        self.assertEqual(kill.call_args_list,[( (process.pid,signal.SIGTERM),),((process.pid,signal.SIGKILL),)])
        self.assertEqual(process.waits,[3,3])

    def test_cleanup_escalates_after_timeout_or_interruption_or_permission_error(self):
        for initial in (subprocess.TimeoutExpired('fixture',3),KeyboardInterrupt(),OSError('wait failed')):
            process=Process()
            with patch.object(group.os,'killpg')as kill,patch.object(process,'wait',side_effect=[initial,0])as wait:
                if isinstance(initial,subprocess.TimeoutExpired):group.stop_group(process)
                else:
                    with self.assertRaises(RuntimeError):group.stop_group(process)
            self.assertEqual(kill.call_count,2);self.assertEqual(wait.call_count,2)
        process=Process()
        with patch.object(group.os,'killpg',side_effect=[PermissionError('fixture'),None])as kill:
            with self.assertRaises(RuntimeError):group.stop_group(process)
        self.assertEqual(kill.call_count,2);self.assertEqual(process.waits,[3,3])

    def run_control(self,mode):
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);path=root/'REQUEST.json';path.write_text('{}');out=root/'native'
            request=dict(worker_argv=['explicit fake process only'],environment=fixed_environment(),budget=rel.BUDGET)
            process=Process();kills=[];admissions=0
            def validate(path):
                nonlocal admissions
                admissions+=1
                if admissions>1:self.assertEqual(kills,[(process.pid,signal.SIGTERM),(process.pid,signal.SIGKILL)])
                return request,out
            def spawn(*args,**kwargs):
                self.assertTrue(kwargs['start_new_session'])
                if mode=='spawn':raise OSError('explicit spawn failure')
                out.mkdir()
                for name in ('RESULT.json','call-journal.jsonl','logical-trace.jsonl.gz','capacity.ram.bin','capacity-events.jsonl'):(out/name).write_bytes(b'host fixture')
                return process
            rss=OSError('explicit proc read failure')if mode=='proc'else KeyboardInterrupt()if mode=='interrupt'else 768*1024+1 if mode=='rss'else 100
            ticks=iter([0,346,346,346]if mode=='wall'else[0,.1,.2,.3,.4,.5,.6,.7,.8])
            disk_calls=0
            def disk(path):
                nonlocal disk_calls
                disk_calls+=1
                return SimpleNamespace(free=1049*1024**2 if mode=='disk'and disk_calls>=3 else 2<<30)
            def check_worker(r,o):
                self.assertEqual(len(kills),2,'worker descendants must be stopped before postvalidation')
                if mode=='post':raise ValueError('explicit postvalidation failure')
            with patch.object(rel,'validate_request',side_effect=validate),patch.object(rel.subprocess,'Popen',side_effect=spawn),\
                 patch.object(rel,'group_rss',side_effect=rss if isinstance(rss,BaseException)else lambda _:rss),\
                 patch.object(rel.time,'monotonic',side_effect=lambda:next(ticks)),\
                 patch.object(rel.shutil,'disk_usage',side_effect=disk),\
                 patch.object(rel,'new_output_bytes',return_value=(64<<20)+1 if mode=='output'else 100),\
                 patch.object(group.os,'killpg',side_effect=lambda pg,sig:kills.append((pg,sig))),\
                 patch.object(rel,'validate_worker_result',side_effect=check_worker),contextlib.redirect_stdout(io.StringIO()):
                code=rel.run(path)
            result=json.loads((root/'EXECUTOR-RESULT.json').read_text())
            self.assertEqual(code,0 if mode=='ok'else 1)
            self.assertEqual(result['passed'],mode=='ok')
            if mode!='spawn':
                self.assertEqual(kills,[(process.pid,signal.SIGTERM),(process.pid,signal.SIGKILL)])
                self.assertEqual(process.waits,[3,3])
                self.assertTrue(result['process_group_terminated_and_leader_reaped'])
            else:self.assertEqual(kills,[])

    def test_resource_exception_interruption_and_normal_cleanup(self):
        for mode in ('ok','rss','wall','disk','output','proc','interrupt','spawn','post'):
            with self.subTest(mode=mode):self.run_control(mode)


if __name__=='__main__':unittest.main()

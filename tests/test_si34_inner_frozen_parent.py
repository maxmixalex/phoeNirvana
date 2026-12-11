"""Fixed-parent admission controls; subprocess doubles never execute ARM."""
import copy
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_inner_frozen_parent as parent


@unittest.skipUnless(parent.RESULT.exists(),'preserved actual successful capture required')
class FrozenParentControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.actual=parent.parent_inputs(parent.RESULT)

    def test_exact_actual_request_and_all_22_sources(self):
        request,receipt,rp,qp,sources=self.actual
        self.assertEqual(qp['sha256'],parent.REQUEST_SHA)
        self.assertEqual(rp['sha256'],parent.RESULT_SHA)
        self.assertEqual(request['sources'],sources);self.assertEqual(len(sources),22)
        self.assertTrue(receipt['passed'])
        command=parent.validator_command()
        self.assertEqual(command[:2],[sys.executable,'-c'])
        self.assertIn('from run_si34_inner_capture import validate_completed_capture',command[2])
        self.assertIn(str(parent.OLD_ROOT/'tools'),command[2])
        self.assertIn(str(parent.RESULT),command[2])

    def test_other_capture_or_changed_request_result_source_refused_before_subprocess(self):
        with patch.object(parent.subprocess,'Popen')as spawn:
            with self.assertRaises(ValueError):parent.validate_parent(parent.RESULT.parent/'other.json')
            spawn.assert_not_called()
        real_pin=parent.pin
        for path in (parent.RESULT,parent.REQUEST,parent.OLD_ROOT/parent.OLD_NAMES[0]):
            def changed(p):
                value=real_pin(p)
                if Path(p)==path:value['sha256']='0'*64
                return value
            with self.subTest(path=path),patch.object(parent,'pin',side_effect=changed),\
                    patch.object(parent.subprocess,'Popen')as spawn:
                with self.assertRaises(ValueError):parent.validate_parent(parent.RESULT)
                spawn.assert_not_called()

    def test_complete_reply_and_stderr_exit_output_bounds(self):
        request,receipt,rp,qp,sources=self.actual
        for mode in ('ok','short','changed','stderr','exit','large'):
            value=dict(request=request,execution_directory=str(parent.RESULT.parent),receipt=receipt)
            if mode=='short':value.pop('request')
            if mode=='changed':value=copy.deepcopy(value);value['receipt']['passed']=False
            process=SimpleNamespace(pid=123456789,returncode=1 if mode=='exit'else 0)
            process.poll=lambda:process.returncode;process.wait=lambda timeout=None:process.returncode
            def spawn(*args,**kwargs):
                self.assertTrue(kwargs['start_new_session'])
                kwargs['stdout'].write(b'x'*((1<<20)+1)if mode=='large'else json.dumps(value).encode())
                kwargs['stdout'].flush()
                if mode=='stderr':kwargs['stderr'].write(b'unexpected');kwargs['stderr'].flush()
                return process
            with self.subTest(mode=mode),patch.object(parent,'parent_inputs',return_value=self.actual),\
                    patch.object(parent.subprocess,'Popen',side_effect=spawn),\
                    patch.object(parent,'group_rss',return_value=100),\
                    patch.object(parent.shutil,'disk_usage',return_value=SimpleNamespace(free=2<<30)),\
                    patch.object(parent,'stop_group')as stopped:
                if mode=='ok':self.assertTrue(parent.validate_parent(parent.RESULT)[3]['full_original_validator_reexecuted'])
                else:
                    with self.assertRaises(ValueError):parent.validate_parent(parent.RESULT)
                stopped.assert_called_once_with(process)

    def test_nested_parent_requires_the_actual_worker_owned_group(self):
        with patch.object(parent.os,'getpgrp',return_value=os.getpid()+1),\
                patch.object(parent.subprocess,'Popen')as spawn:
            with self.assertRaisesRegex(ValueError,'own the monitored'):parent.validate_parent(parent.RESULT,inside_monitored_worker=True)
            spawn.assert_not_called()


if __name__=='__main__':unittest.main()

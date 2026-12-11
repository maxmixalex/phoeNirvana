"""Exact geometry gates, unchanged legacy configuration and native preflight."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform import diagnose,example_request
from phoeplatform.storage import STANDARD8192,STANDARD_TUPLE,LEGACY_TUPLE,verify_binding,runtime_binding


class StorageBindingTests(unittest.TestCase):
    def test_explicit_tuple_has_no_inherited_boot_or_hardware_acceptance(self):
        request=example_request(STANDARD_TUPLE);report=diagnose(request)
        self.assertTrue(report['configuration_recognized'])
        self.assertFalse(report['model_execution_authorized'])
        self.assertFalse(report['historically_observed_capabilities']['single_CPU_resident_boot_with_original_physical_backend'])
        for key,value in [('sectors',15555),('uuid','0'*32),('initial_container_sha256','0'*64),
                          ('resource_contract_sha256','0'*64),('transaction_protocol',True)]:
            altered=copy.deepcopy(request);altered['storage'][key]=value
            self.assertFalse(diagnose(altered)['configuration_recognized'])
        legacy=example_request(LEGACY_TUPLE)
        self.assertNotIn('storage',legacy)
        self.assertTrue(diagnose(legacy)['configuration_recognized'])

    def test_legacy_binding_and_new_unbound_runtime_are_rejected(self):
        legacy=diagnose(example_request(LEGACY_TUPLE))
        self.assertIsNone(runtime_binding(legacy,{}))
        with self.assertRaises(ValueError):runtime_binding(legacy,{'storage_binding':{}})
        with self.assertRaises(KeyError):runtime_binding(diagnose(example_request(STANDARD_TUPLE)),{})

    def test_binding_does_not_accept_coerced_or_relaxed_geometry(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'binding.json'
            base=dict(schema='si34-offline-storage-binding/1',storage=STANDARD8192,inputs={},
                      model_execution_authorized=False,physical_launch_allowed=False)
            for key,value in [('sectors',8191),('transaction_protocol',True),('uuid','0'*32)]:
                record=copy.deepcopy(base);record['storage'][key]=value
                path.write_text(json.dumps(record))
                with self.assertRaisesRegex(ValueError,'unsupported offline storage binding'):verify_binding(path)

    def test_native_preflight_both_exact_geometries_and_cross_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);source=d/'geometry.c'
            source.write_text('#define main baseline_main\n#include "'+str(ROOT/'tools/test_si34_launcher_preflight.c')+'"\n#undef main\n'+
                'int main(void) { int r=baseline_main(); struct pnl_observation o; reset(); '+
                'uint32_t other=PNL_CONTAINER_SECTORS==8192u?15555u:8192u; '+
                'word(identity+16,other);word(identity+20,22528u+2048u*other); '+
                'assert(pnl_check_existing(&io,0,scratch,4096,identity,&o)==PNL_ARGUMENT && file.opens==0); return r; }\n')
            for sectors in (15555,8192):
                exe=d/f'preflight-{sectors}'
                command=[shutil.which('cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-DPN_LAUNCH_NATIVE',
                    f'-DPNL_CONTAINER_SECTORS={sectors}u','-I'+str(ROOT/'src/launcher'),
                    '-I'+str(ROOT/'src/stock_container'),str(source),str(ROOT/'src/launcher/pn_launcher_preflight.c'),
                    str(ROOT/'src/stock_container/pnsc_transaction.c'),'-o',str(exe)]
                subprocess.run(command,check=True,capture_output=True)
                run=subprocess.run([str(exe)],check=True,capture_output=True,text=True)
                self.assertIn('TOTAL 19 PASS',run.stdout)
            invalid=subprocess.run([shutil.which('cc'),'-std=c11','-DPNL_CONTAINER_SECTORS=4096u',
                '-I'+str(ROOT/'src/launcher'),'-x','c','-fsyntax-only','-'],
                input='#include "pn_launcher_preflight.h"\n',text=True,capture_output=True)
            self.assertNotEqual(invalid.returncode,0)
            self.assertIn('Unsupported offline Launcher geometry',invalid.stderr)


if __name__=='__main__':unittest.main()

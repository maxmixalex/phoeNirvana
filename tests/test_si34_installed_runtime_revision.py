"""Host-only revision rejection and actual preserved-image delta regressions."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tools/si34_launcher_handoff')]
import installed_runtime_revision as rev
import installed_launcher as entry
from si34_launcher_manifest import file_pin
from test_si34_installed_launcher import upload_plan

WORKSPACE=ROOT.parent
OLD=WORKSPACE/'builds/integrated-standard-r5/runtime/runtime.json'
NEW=WORKSPACE/'builds/integrated-standard-r6/runtime/runtime.json'
MODULE=WORKSPACE/'builds/log-progress-r1/log-progress.json'

@unittest.skipUnless(all(p.is_file()for p in (OLD,NEW,MODULE)),'exact retained r5/r6 artifacts absent')
class ActualRevisionImages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old=json.loads(OLD.read_text());cls.new=json.loads(NEW.read_text())
        cls.oi=Path(cls.old['model_image']['path']).read_bytes();cls.ni=Path(cls.new['model_image']['path']).read_bytes()
    def check_delta(self,new=None,oi=None,ni=None):
        return rev.runtime_delta(self.old,self.new if new is None else new,self.oi if oi is None else oi,
                                 self.ni if ni is None else ni,MODULE)
    def test_full_real_images_have_only_exact_two_regions(self):
        result=self.check_delta();self.assertTrue(result['all_other_bytes_equal'])
        self.assertEqual(result['image_bytes'],24100864);self.assertTrue(result['seven_native_modules_equal'])
    def test_extra_image_byte_is_rejected(self):
        bad=bytearray(self.ni);bad[0x4000]^=1
        with self.assertRaisesRegex(ValueError,'outside exact hook'):self.check_delta(ni=bytes(bad))
    def test_old_page_must_be_actual_A7(self):
        bad=bytearray(self.oi);bad[rev.START-rev.BASE]=0
        with self.assertRaisesRegex(ValueError,'original A7'):self.check_delta(oi=bytes(bad))
    def test_geometry_and_identity_cannot_be_relabelled(self):
        for key,value in [('sectors',15555),('container_format',2),('reserved_end',0x11800000)]:
            bad=copy.deepcopy(self.new);bad[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check_delta(new=bad)
        bad=copy.deepcopy(self.new);bad['storage_identity']['resource_contract_sha256']='0'*64
        with self.assertRaises(ValueError):self.check_delta(new=bad)
    def test_existing_module_manifest_or_metadata_cannot_change(self):
        for what in ('manifest','metadata','extra_module'):
            bad=copy.deepcopy(self.new)
            if what=='manifest':bad['native_modules'][2]['manifest']['sha256']='0'*64
            elif what=='metadata':bad['native_modules'][2]['physical_start']+=4096
            else:bad['native_modules'].append(copy.deepcopy(bad['native_modules'][0]))
            with self.subTest(what=what),self.assertRaises(ValueError):self.check_delta(new=bad)
    def test_new_module_metadata_and_canary_must_match_actual_bytes(self):
        for what in ('extent','row','page'):
            bad=copy.deepcopy(self.new)
            if what=='extent':bad['used_resident_bytes']-=4096
            elif what=='row':bad['native_modules'][-1]['private_mapping']=True
            else:bad['native_modules'][-1]['pages']['sha256']='0'*64
            with self.subTest(what=what),self.assertRaises(ValueError):self.check_delta(new=bad)
    def test_actual_ELF_cannot_attest_modified_binary(self):
        folder=NEW.parents[1]/'launcher'
        if not (folder/'BUILD.json').exists():self.skipTest('final new Launcher absent')
        binary=(folder/'launcher.bin').read_bytes();rev.elf_binary(folder/'launcher.elf',binary)
        changed=bytearray(binary);changed[0]^=1
        with self.assertRaisesRegex(ValueError,'ELF code/data'):rev.elf_binary(folder/'launcher.elf',bytes(changed))
    def test_execution_source_and_fixed_SRAM_metadata_are_closed(self):
        paths=[p.parents[1]/'launcher/BUILD.json' for p in (OLD,NEW)]
        if not all(p.exists()for p in paths):self.skipTest('final Launcher builds absent')
        old,new=[json.loads(p.read_text())for p in paths];rev.launcher_sources(old,new)
        bad=copy.deepcopy(new);key=next(k for k in bad['sources']if k.endswith('/boot/src/compressed_sram.c'))
        bad['sources'][key]['sha256']='0'*64
        # Isolate the cross-build comparison from the separate on-disk hash guard.
        with patch.object(rev,'pinned'),self.assertRaisesRegex(ValueError,'execution sources'):
            rev.launcher_sources(old,bad)
        bad=copy.deepcopy(new);bad['sram']['stack_bottom']-=64
        with self.assertRaisesRegex(ValueError,'fixed Launcher SRAM'):rev.launcher_sources(old,bad)

class RevisionAncestry(unittest.TestCase):
    def test_parent_or_inputs_require_revision_marker(self):
        rp={'path':'/revision','bytes':1,'sha256':'revision'}
        parent={'schema':'si34-live-launcher-model-result/2','installed_launcher':{'runtime_revision':rp}}
        plan={'schema':'si34-live-launcher-execution-plan/2','inputs':{'installation_revision':rp},
              'installed_launcher':{'runtime_revision':rp}}
        entry.require_marker(parent,plan)
        for field in ('marker','inputs','different'):
            bad=copy.deepcopy(plan)
            if field=='marker':bad['installed_launcher'].pop('runtime_revision')
            elif field=='inputs':bad['inputs'].pop('installation_revision')
            else:bad['installed_launcher']['runtime_revision']={'path':'/other'}
            with self.subTest(field=field),self.assertRaises(ValueError):entry.require_marker(parent,bad)
    def test_old_upload_cannot_be_borrowed_for_revision(self):
        bp={'path':'/newbuild'};cp={'path':'/completion'};rp={'path':'/revision'}
        parent=dict(schema='si34-live-launcher-model-result/2',upload_and_GET_accepted=True,
            model_segment_accepted=True,source_inputs_unchanged=True,USB_all_actions_complete=True,
            installed_launcher=dict(phase='upload',build=bp,completion=cp))
        # Failure occurs before any file or readback metadata is inspected.
        with self.assertRaisesRegex(ValueError,'another runtime revision'):
            entry.exact_upload(parent,bp,cp,{},rp)
    def test_revision_metadata_is_recomputed_not_trusted(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp);cp=p/'completion';bp=p/'build';mp=p/'module';rp=p/'revision'
            for f in (cp,bp,mp):f.write_text('{}')
            record=dict(schema=rev.SCHEMA,tool=file_pin(rev.__file__),completion=file_pin(cp),
                        new_build=file_pin(bp),log_module=file_pin(mp),image_delta={'all_other_bytes_equal':True})
            rp.write_text(json.dumps(record))
            with patch.object(rev,'create',return_value=record)as create:
                self.assertEqual(rev.verify(rp,cp,bp),record);create.assert_called_once()
            forged=copy.deepcopy(record);forged['image_delta']['all_other_bytes_equal']=False;rp.write_text(json.dumps(forged))
            with patch.object(rev,'create',return_value=record),self.assertRaisesRegex(ValueError,'actual evidence'):
                rev.verify(rp,cp,bp)
    def test_new_build_and_completion_cannot_be_mixed(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp);cp=p/'completion';bp=p/'build';rp=p/'revision'
            cp.write_text('{}');bp.write_text('{}')
            record=dict(schema=rev.SCHEMA,tool=file_pin(rev.__file__),completion=file_pin(cp),new_build=file_pin(bp))
            record['new_build']['sha256']='0'*64;rp.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError,'mixed revision'):rev.verify(rp,cp,bp)
    def test_revision_keeps_exact_existing_transfer_shape(self):
        plan,inputs=upload_plan();entry.execution_shape(plan,inputs)
        bad=copy.deepcopy(plan);bad['argv']+=['--send-file','/container','/phoe-os.pnsc']
        with self.assertRaises(ValueError):entry.execution_shape(bad,inputs)

if __name__=='__main__':unittest.main()

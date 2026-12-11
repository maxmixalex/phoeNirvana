"""Synthetic receipt admission tests, never guest/model acceptance evidence."""
import copy,json,pathlib,sys,tempfile,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tools/si34_launcher_handoff')]
from ordinary_promotion import actions,command,staged_anchor,validate_ui
from ordinary_container import result_scope
from si34_launcher_manifest import file_pin
class PromotionAdmissionTests(unittest.TestCase):
    def test_exact_alias_get_receipt_and_reject_wrong_phase_or_bytes(self):
        with tempfile.TemporaryDirectory()as tmp:
            out=pathlib.Path(tmp)
            def write(name,value):
                p=out/name;p.write_text(json.dumps(value));return file_pin(p)
            p=out/'container';p.write_bytes(b'synthetic exact test bytes');container=file_pin(p)
            build=dict(inputs=dict(binding=write('binding',{}),container=container,launcher_build=write('launcher',{})))
            expected=dict(binding={'manifest':build['inputs']['binding']},container=container,build=build['inputs']['launcher_build'])
            plan=dict(phase='container-alias-get',build=expected['build'],argv=['model'],environment={})
            pin=write('plan',plan)
            inv=write('inv',dict(plan=pin,argv=plan['argv'],environment={},inputs=dict(container=container)))
            parent=dict(schema='si34-live-launcher-model-result/2',model_segment_accepted=True,
                source_inputs_unchanged=True,container_staging=result_scope('container-alias-get',expected,True),
                readbacks=dict(container=dict(exact=True,expected=container,actual=container)),plan=pin,invocation=inv)
            staged_anchor(parent,build)
            for key,value in [('model_segment_accepted',False),('source_inputs_unchanged',False),('schema','other')]:
                bad=copy.deepcopy(parent);bad[key]=value
                with self.assertRaises(ValueError):staged_anchor(bad,build)
            bad=copy.deepcopy(parent);bad['container_staging']['remote']='/phoe-os.pnsc'
            with self.assertRaises(ValueError):staged_anchor(bad,build)
            p.write_bytes(b'changed after GET')
            with self.assertRaises(ValueError):staged_anchor(parent,build)
    def test_upload_fixed_remote_and_UI_only_normal_keys(self):
        record=dict(artifact=dict(path='/input/si34-promote.tns'))
        out=pathlib.Path('/out');inputs=dict(model=dict(path='/model'),snapshot=dict(path='/pair.snp'))
        upload=actions('promotion-upload',record,out,dict(seconds=15,events=[]))
        self.assertEqual(upload,['--usb-after-us','500000','--send-file','/input/si34-promote.tns',
            '/si34-promote.tns','--get-file','/si34-promote.tns','/out/readback-si34-promote.tns','--stop-after-usb'])
        with self.assertRaises(ValueError):actions('promotion-upload',record,out,dict(seconds=15,events=[dict(at=1,keys=['enter'])]))
        ui=dict(seconds=5,events=[dict(at=1,keys=['enter'])])
        argv=command(inputs,out,ui,'promotion-ui',record)
        self.assertEqual(argv[-10:],['--key-at-us','1000000','0','1','1','--key-at-us','1090000','0','1','0'])
        self.assertNotIn('--send-file',argv);self.assertNotIn('--entry',argv);self.assertNotIn('--stop-pc',argv)
        with self.assertRaises(ValueError):actions('promotion-ui',record,out,dict(seconds=1,events=[dict(at=2,keys=['enter'])]))
    def test_normal_touchpad_frame_encoding_and_bounds(self):
        ui=dict(seconds=3,events=[],touch=[[1,.5,.9,1,0],[1.08,.5,.9,1,1],[1.25,.5,.9,0,0]],frames=[.5,2.8])
        argv=actions('promotion-ui',{},pathlib.Path('/out'),ui)
        self.assertEqual(argv[:6],['--touch-at-us','1000000','0.5','0.9','1','0'])
        self.assertEqual(argv[-4:],['--frame-at-us','500000','--frame-at-us','2800000'])
        for change in ([3,.5,.9,0,0],[-1,.5,.9,0,0],[1,float('nan'),.9,0,0],
                       [1,1.1,.9,0,0],[1,.5,.9,2,0],[1,.5,.9,True,0],[1,.5,.9,0],
                       [float('inf'),.5,.9,0,0]):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_ui('promotion-ui',dict(seconds=3,touch=[change]))
        for frames in ([0],[3.1],[float('nan')],[float('inf')],[1]*33):
            with self.subTest(frames=frames),self.assertRaises(ValueError):validate_ui('promotion-ui',dict(seconds=3,frames=frames))
        with self.assertRaises(ValueError):validate_ui('promotion-upload',ui)
        with self.assertRaises(ValueError):validate_ui('promotion-ui',dict(seconds=3,touch=ui['touch']*86))
        with self.assertRaises(ValueError):validate_ui('promotion-ui',dict(seconds=3,stop_before_pc=0x10000000))
if __name__=='__main__':unittest.main()

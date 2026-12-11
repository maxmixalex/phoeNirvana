"""Host-only real-C container tests for reversible uninstall transactions."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import si34_manage as m
import si34_uninstall as u

UUID='7133030405060708090a0b0c0d0e0f10'


class ControlRecords(unittest.TestCase):
    def test_size_bound_precedes_hash_or_content_read(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'control.json'
            with p.open('wb') as stream:
                stream.truncate((16 << 20)+1)
            before=p.stat()
            with m.Source(p) as source, patch('si34_manage.digest_fd',side_effect=AssertionError('hash scan entered')) as digest:
                with self.assertRaisesRegex(ValueError,'control record too large'):
                    u.read_json(source)
                digest.assert_not_called()
            self.assertEqual(m.signature(p.stat()),m.signature(before))

    def test_ambiguous_or_nonfinite_controls_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'control.json'
            fixtures=[('{"selected":[],"selected":["foreign"]}','duplicate control record key'),
                      ('{"nested":{"keep":true,"keep":false}}','duplicate control record key')]
            fixtures += [('{"value":'+literal+'}','non-finite control record number')
                         for literal in ('NaN','Infinity','-Infinity','1e309','-1e309')]
            for raw,message in fixtures:
                with self.subTest(raw=raw):
                    p.write_text(raw)
                    with m.Source(p) as source, self.assertRaisesRegex(ValueError,message):
                        u.read_json(source)
                    self.assertEqual(p.read_text(),raw)

    def test_regular_control_pin_and_deep_input_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'control.json';raw=b'{"value":1.5,"nested":{"count":2}}'
            p.write_bytes(raw)
            with m.Source(p) as source:
                pin,value=u.read_json(source)
                self.assertEqual(pin,dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
                self.assertEqual(value,dict(value=1.5,nested=dict(count=2)))
            text='quoted " '+('['*2000)+' \\ '
            p.write_text(json.dumps(dict(text=text)))
            with m.Source(p) as source:
                self.assertEqual(u.read_json(source)[1],dict(text=text))
            p.write_text('['*2000+'0'+']'*2000)
            with m.Source(p) as source, self.assertRaisesRegex(ValueError,'nesting exceeds 64 levels'):
                u.read_json(source)

    def test_exact_structural_depth_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'control.json'
            p.write_text('['*64+'0'+']'*64)
            with m.Source(p) as source:
                unused,value=u.read_json(source)
            for unused in range(64):
                self.assertEqual(len(value),1)
                value=value[0]
            self.assertEqual(value,0)
            p.write_text('['*65+'0'+']'*65)
            with m.Source(p) as source, self.assertRaisesRegex(ValueError,'nesting exceeds 64 levels'):
                u.read_json(source)


class Quarantine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler=m.native_tool()
        cls.executable,cls.native_proof=cls.compiler.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.compiler.__exit__(None,None,None)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='si34-uninstall-test-')
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.root=self.base/'owned';self.root.mkdir()
        (self.root/'nested').mkdir()
        self.native('create',self.root/'disk.pnsc','8',UUID)
        for name,data in [('Launcher.tns',b'program'),('payload.tns',b'payload'),
                          ('notes.tns',b'owned user notes'),('nested/work.tns',b'nested user data')]:
            (self.root/name).write_bytes(data)
        self.backup=self.base/'backup'
        m.backup(self.root/'disk.pnsc',self.backup,UUID)
        self.before=self.bytes(self.root)
        self.backup_before=self.bytes(self.backup)
        self.serial=0

    def native(self,*args):
        p=subprocess.run([str(self.executable),*map(str,args)],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        return json.loads(p.stdout)

    def bytes(self,path):
        return {str(p.relative_to(path)):p.read_bytes()for p in path.rglob('*')if p.is_file()}

    def prepared(self,*,programs=('Launcher.tns','payload.tns'),data=(),preserve=()):
        self.serial+=1
        review=self.base/('review-'+str(self.serial)+'.json')
        tx=self.base/('transaction-'+str(self.serial))
        u.review(self.root,'disk.pnsc',self.backup,review,UUID,
                 programs=programs,data=data,preserve=preserve)
        result=u.prepare(review,self.root,tx)
        return review,tx,result['expected_plan_sha256']

    def run_op(self,tx,digest,direction,**kwargs):
        return u.operate(tx,digest,self.root,direction=direction,**kwargs)

    def assert_backup(self):
        self.assertEqual(self.bytes(self.backup),self.backup_before)

    def test_default_preserves_data_and_reversible_idempotent_program_removal(self):
        review,tx,digest=self.prepared()
        v=json.loads(review.read_text())
        self.assertTrue(v['default_container_retained'])
        self.assertEqual(v['data_candidates'],[])
        result=self.run_op(tx,digest,'apply')
        self.assertEqual(result['state'],'committed')
        for name in ('disk.pnsc','notes.tns','nested/work.tns'):
            self.assertEqual((self.root/name).read_bytes(),self.before[name])
        self.assertFalse((self.root/'Launcher.tns').exists())
        self.assertEqual(self.run_op(tx,digest,'apply')['moves_this_call'],[])
        self.assertEqual(self.run_op(tx,digest,'rollback')['state'],'rolled-back')
        self.assertEqual(self.run_op(tx,digest,'rollback')['moves_this_call'],[])
        self.assertEqual(self.bytes(self.root),self.before)
        self.assert_backup()

    def test_explicit_data_including_current_container_is_reversibly_quarantined(self):
        review,tx,digest=self.prepared(data=('disk.pnsc','notes.tns'))
        v=json.loads(review.read_text())
        self.assertFalse(v['default_container_retained'])
        self.assertEqual(v['user_preserve_paths'],[])
        result=self.run_op(tx,digest,'apply')
        self.assertEqual(result['positions']['disk.pnsc'],'quarantine')
        self.assertFalse((self.root/'disk.pnsc').exists())
        self.assertEqual((self.root/'nested/work.tns').read_bytes(),self.before['nested/work.tns'])
        self.assertEqual(self.run_op(tx,digest,'rollback')['state'],'rolled-back')
        self.assertEqual(self.bytes(self.root),self.before)
        self.assert_backup()

    def test_actual_legacy_review_cannot_authorize_apply(self):
        old=self.base/'legacy.json'
        m.uninstall_plan(self.root,'disk.pnsc',self.backup,old,UUID,programs=['Launcher.tns'])
        tx=self.base/'unprepared'
        with self.assertRaisesRegex(ValueError,'legacy review/1'):
            u.prepare(old,self.root,tx)
        self.assertFalse(tx.exists());self.assertEqual(self.bytes(self.root),self.before)

    def test_explicit_preservation_is_not_overridden_by_data_selection(self):
        for index,preserve in enumerate([['disk.pnsc'],['.'],['nested']]):
            data=['nested/work.tns'] if preserve==['nested'] else ['disk.pnsc']
            output=self.base/('conflict-'+str(index))
            with self.subTest(preserve=preserve),self.assertRaisesRegex(ValueError,'preserve conflicts'):
                u.review(self.root,'disk.pnsc',self.backup,output,UUID,data=data,preserve=preserve)
            self.assertFalse(output.exists())
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_wrong_plan_hash_or_owned_root_does_not_move_files(self):
        unused,tx,digest=self.prepared()
        with self.assertRaisesRegex(ValueError,'manifest hash differs'):
            self.run_op(tx,'0'*64,'apply')
        with self.assertRaisesRegex(ValueError,'owned root'):
            u.operate(tx,digest,self.base,direction='apply')
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_symlink_escape_and_existing_transaction_rejected(self):
        output=self.base/'bad.json'
        with self.assertRaisesRegex(ValueError,'unsafe relative'):
            u.review(self.root,'disk.pnsc',self.backup,output,UUID,programs=['../notes.tns'])
        alias=self.root/'alias';alias.symlink_to(self.backup/'container.pnsc')
        with self.assertRaisesRegex(ValueError,'symlink or special'):
            u.review(self.root,'disk.pnsc',self.backup,output,UUID)
        alias.unlink()
        review,tx,unused=self.prepared()
        with self.assertRaises(FileExistsError):
            u.prepare(review,self.root,tx)
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_cross_filesystem_quarantine_rejected_before_publication(self):
        other=Path('/dev/shm')
        if not other.is_dir() or other.stat().st_dev==self.root.stat().st_dev:
            self.skipTest('separate tmpfs unavailable')
        review=self.base/'cross.json'
        u.review(self.root,'disk.pnsc',self.backup,review,UUID,programs=['Launcher.tns'])
        with tempfile.TemporaryDirectory(dir=other,prefix='si34-test-')as temp:
            output=Path(temp)/'transaction'
            with self.assertRaisesRegex(ValueError,'share the owned root filesystem'):
                u.prepare(review,self.root,output)
            self.assertFalse(output.exists())
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_atomic_apply_collision_preserves_both_files(self):
        unused,tx,digest=self.prepared()
        conflict=tx/'000000.payload'
        def race(event,item):
            if event=='before_move':
                conflict.write_bytes(b'foreign destination')
        with self.assertRaises(FileExistsError):
            self.run_op(tx,digest,'apply',_hook=race)
        self.assertEqual(conflict.read_bytes(),b'foreign destination')
        self.assertEqual(self.bytes(self.root),self.before)
        with self.assertRaisesRegex(ValueError,'exactly one endpoint'):
            self.run_op(tx,digest,'apply')
        self.assert_backup()

    def test_rollback_collision_preserves_quarantine_and_new_original_name(self):
        unused,tx,digest=self.prepared()
        self.run_op(tx,digest,'apply')
        originals=self.bytes(tx)
        (self.root/'Launcher.tns').write_bytes(b'new unrelated file')
        with self.assertRaisesRegex(ValueError,'exactly one endpoint'):
            self.run_op(tx,digest,'rollback')
        self.assertEqual((self.root/'Launcher.tns').read_bytes(),b'new unrelated file')
        self.assertEqual(self.bytes(tx),originals)
        self.assert_backup()

    def test_retained_content_and_directory_identity_drift_rejected(self):
        unused,tx,digest=self.prepared()
        (self.root/'notes.tns').write_bytes(b'changed user document')
        with self.assertRaisesRegex(ValueError,'file bytes changed'):
            self.run_op(tx,digest,'apply')
        self.assertEqual((self.root/'Launcher.tns').read_bytes(),self.before['Launcher.tns'])
        self.assert_backup()

    def test_same_file_inode_in_replaced_directory_is_not_same_owned_subtree(self):
        unused,tx,digest=self.prepared()
        prior=self.base/'old-nested'
        (self.root/'nested').rename(prior);(self.root/'nested').mkdir()
        (prior/'work.tns').rename(self.root/'nested/work.tns')
        with self.assertRaisesRegex(ValueError,'directory identity'):
            self.run_op(tx,digest,'apply')
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_transaction_lock_and_changed_backup_rejected(self):
        unused,tx,digest=self.prepared()
        import fcntl
        with (tx/'.lock').open('r+b') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_op(tx,digest,'apply')
        with (self.backup/'MANIFEST.json').open('ab')as f:f.write(b' ')
        with self.assertRaisesRegex(ValueError,'backup pins changed'):
            self.run_op(tx,digest,'apply')
        self.assertEqual(self.bytes(self.root),self.before)

    def test_unknown_control_or_corrupt_intent_never_runs(self):
        unused,tx,digest=self.prepared()
        (tx/'unknown').write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'unexpected quarantine entry'):
            self.run_op(tx,digest,'apply')
        (tx/'unknown').unlink()
        (tx/'APPLYING.json.intent').write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'intent template differs'):
            self.run_op(tx,digest,'apply')
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_existing_intent_is_resynced_after_marker_fsync_failure(self):
        from unittest import mock
        unused,tx,digest=self.prepared()
        sync=os.fsync;transaction_inode=tx.stat().st_ino
        def fail_marker(fd):
            if os.fstat(fd).st_ino==transaction_inode and (tx/'APPLYING.json').exists():
                raise OSError(5,'fixture marker fsync failure')
            return sync(fd)
        with mock.patch.object(os,'fsync',side_effect=fail_marker):
            with self.assertRaisesRegex(OSError,'marker fsync failure'):
                self.run_op(tx,digest,'apply')
        self.assertTrue((tx/'APPLYING.json').exists())
        self.assertEqual(self.bytes(self.root),self.before)
        synced=[]
        def observe(fd):
            if os.fstat(fd).st_ino==transaction_inode:synced.append(fd)
            return sync(fd)
        def before(event,item):
            if event=='before_move':self.assertTrue(synced,'intent not re-fsynced before rename')
        with mock.patch.object(os,'fsync',side_effect=observe):
            self.assertEqual(self.run_op(tx,digest,'apply',_hook=before)['state'],'committed')
        self.assertEqual(self.run_op(tx,digest,'rollback')['state'],'rolled-back')
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def test_failure_after_rename_can_resume_without_rewriting_or_overwriting(self):
        unused,tx,digest=self.prepared(data=('disk.pnsc',))
        def fail(event,item):
            if event=='after_rename':raise OSError(5,'fixture after-rename interruption')
        with self.assertRaisesRegex(OSError,'after-rename interruption'):
            self.run_op(tx,digest,'apply',_hook=fail)
        partial=self.run_op(tx,digest,'status')
        self.assertEqual(partial['state'],'applying')
        self.assertEqual(list(partial['positions'].values()).count('quarantine'),1)
        self.assertEqual(self.run_op(tx,digest,'apply')['state'],'committed')
        self.assertEqual(self.run_op(tx,digest,'rollback')['state'],'rolled-back')
        self.assertEqual(self.bytes(self.root),self.before);self.assert_backup()

    def crash(self,tx,digest,direction,event):
        script=("import sys,os;sys.path.insert(0,sys.argv[1]);import si34_uninstall as u;"
                "u.operate(sys.argv[2],sys.argv[3],sys.argv[4],direction=sys.argv[5],"
                "_hook=lambda e,i:os._exit(83) if e==sys.argv[6] else None)")
        r=subprocess.run([sys.executable,'-B','-c',script,str(ROOT/'tools'),
                          str(tx),digest,str(self.root),direction,event],
                         capture_output=True,text=True,timeout=120)
        self.assertEqual(r.returncode,83,r.stdout+r.stderr)

    def test_real_process_exit_at_intent_and_after_rename_in_both_directions(self):
        for event in ('intent','after_rename'):
            with self.subTest(event=event):
                unused,tx,digest=self.prepared(data=('disk.pnsc',))
                self.crash(tx,digest,'apply',event)
                self.assertEqual(self.run_op(tx,digest,'apply')['state'],'committed')
                self.crash(tx,digest,'rollback',event)
                with self.assertRaisesRegex(ValueError,'rollback has started'):
                    self.run_op(tx,digest,'apply')
                self.assertEqual(self.run_op(tx,digest,'rollback')['state'],'rolled-back')
                self.assertEqual(self.bytes(self.root),self.before)
                self.assert_backup()


if __name__=='__main__':
    unittest.main()

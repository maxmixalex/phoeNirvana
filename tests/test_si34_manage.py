"""Actual native strict C + filesystem publication/interruption regressions."""
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('manage',ROOT/'tools/si34_manage.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
UUID='7133030405060708090a0b0c0d0e0f10'
OTHER='8233030405060708090a0b0c0d0e0f10'

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

class Management(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build=m.native_tool();cls.executable,cls.proof=cls.build.__enter__()
    @classmethod
    def tearDownClass(cls):cls.build.__exit__(None,None,None)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.source=self.root/'disk.pnsc';self.native('create',self.source,8,UUID)
        self.payload=self.root/'payload.bin';self.payload.write_bytes(b'A'*2048)
        self.native('write',self.source,2,3,self.payload)
        # A committed journal plus incomplete logical replay is recoverable.
        with self.source.open('r+b')as f:f.seek(m.OVERHEAD+3*2048);f.write(b'Z'*2048)
        self.original=self.source.read_bytes();self.before=m.source_pin(self.source)
        @contextlib.contextmanager
        def reuse():yield self.executable,self.proof
        self.native_patch=patch.object(m,'native_tool',reuse);self.native_patch.start()
    def tearDown(self):self.native_patch.stop();self.tmp.cleanup()
    def native(self,*args):
        r=subprocess.run([str(self.executable),*map(str,args)],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr);return json.loads(r.stdout)
    def assert_source(self):
        self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(m.source_pin(self.source),self.before)
    def backup(self,name='backup'):
        target=self.root/name;m.backup(self.source,target,UUID);return target
    def test_actual_C_inspect_backup_restore_preserves_original_journal(self):
        inspected=m.inspect(self.source,UUID);self.assertTrue(inspected['verification']['replay_changes_captured_bytes'])
        self.assertEqual(inspected['verification']['native_strict']['last_txid'],2)
        self.assert_source();backup=self.backup()
        self.assertEqual((backup/'container.pnsc').read_bytes(),self.original)
        target=self.root/'restored';result=m.restore(backup,target,UUID)
        self.assertTrue(result['manifest']['replay_changed_captured_bytes'])
        restored=(target/'container.pnsc').read_bytes()
        self.assertEqual(restored[m.OVERHEAD+3*2048:m.OVERHEAD+4*2048],b'A'*2048)
        self.assertEqual(restored[:m.OVERHEAD],self.original[:m.OVERHEAD])
        self.assertFalse(m.inspect(target/'container.pnsc',UUID)['verification']['replay_changes_captured_bytes'])
        self.assertEqual((backup/'container.pnsc').read_bytes(),self.original);self.assert_source()

    def uninstall_fixture(self):
        installed=self.root/'installation';installed.mkdir()
        (installed/'disk.pnsc').write_bytes(self.original)
        (installed/'Launcher.tns').write_bytes(b'program launcher')
        (installed/'payload.bin').write_bytes(b'program runtime')
        (installed/'homework.tns').write_bytes(b'user homework')
        backup=self.backup();plan=self.root/'uninstall.json'
        m.uninstall_plan(installed,'disk.pnsc',backup,plan,UUID,
                         programs=['Launcher.tns','payload.bin'],preserve=['homework.tns'])
        return installed,backup,plan

    def cli(self,*args,code=0):
        result=subprocess.run([sys.executable,str(ROOT/'tools/si34_manage.py'),
                               *map(str,args)],capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,code,result.stdout+'\n'+result.stderr)
        return result

    def strict_review(self,installed,backup,review,*,extra=()):
        return self.cli('uninstall','review','--owned-root',installed,
                        '--container','disk.pnsc','--backup',backup,
                        '--expected-uuid',UUID,'--program','Launcher.tns',
                        '--program','payload.bin','--output',review,*extra)

    def test_uninstall_cli_uses_review2_full_reversible_lifecycle(self):
        installed,backup,legacy=self.uninstall_fixture()
        review=self.root/'review with spaces.json';tx=self.root/'transaction with spaces'
        before={p.name:p.read_bytes()for p in installed.iterdir()}
        self.strict_review(installed,backup,review,extra=('--preserve','homework.tns'))
        record=json.loads(review.read_text())
        self.assertEqual(record['schema'],'si34-host-uninstall-review/2')
        self.assertTrue(record['default_container_retained'])
        self.assertEqual(record['data_candidates'],[])
        prepared=json.loads(self.cli('uninstall','prepare','--review',review,
            '--owned-root',installed,'--transaction',tx).stdout)
        args=['--owned-root',installed,'--transaction',tx,
              '--expected-plan-sha256',prepared['expected_plan_sha256']]
        self.assertEqual(json.loads(self.cli('uninstall','status',*args).stdout)['state'],'prepared')
        bad=args[:-1]+['0'*64]
        self.cli('uninstall','apply',*bad,code=1)
        self.assertEqual({p.name:p.read_bytes()for p in installed.iterdir()},before)
        result=json.loads(self.cli('uninstall','apply',*args).stdout)
        self.assertEqual(result['schema'],'si34-host-uninstall-result/1')
        self.assertEqual(result['state'],'committed')
        self.assertFalse(result['permanent_deletion_implemented'])
        self.assertEqual(sorted(p.name for p in installed.iterdir()),['disk.pnsc','homework.tns'])
        for name in ('disk.pnsc','homework.tns'):
            self.assertEqual((installed/name).read_bytes(),before[name])
        self.assertEqual(json.loads(self.cli('uninstall','resume',*args).stdout)['moves_this_call'],[])
        self.assertEqual(json.loads(self.cli('uninstall','rollback',*args).stdout)['state'],'rolled-back')
        self.assertEqual(json.loads(self.cli('uninstall','status',*args).stdout)['state'],'rolled-back')
        self.assertEqual({p.name:p.read_bytes()for p in installed.iterdir()},before)
        self.assertEqual((backup/'container.pnsc').read_bytes(),self.original)

    def test_uninstall_cli_legacy_plan_never_authorizes_moves(self):
        installed,backup,plan=self.uninstall_fixture();tx=self.root/'transaction'
        before=m.inventory(installed);old=plan.read_bytes()
        self.cli('uninstall',plan,tx,code=2)
        self.assertFalse(tx.exists())
        failed=self.cli('uninstall','prepare','--review',plan,
                        '--owned-root',installed,'--transaction',tx,code=1)
        self.assertIn('new explicit review/2 required',failed.stderr)
        self.assertEqual(m.inventory(installed),before)
        self.assertEqual(plan.read_bytes(),old);self.assertFalse(tx.exists())
        self.assertEqual((backup/'container.pnsc').read_bytes(),self.original)
        self.assertFalse(hasattr(m,'uninstall'))

    def test_uninstall_cli_preserves_strict_control_record_rejection(self):
        control=self.root/'bad.json';tx=self.root/'not-created'
        fixtures=[('{"schema":1,"schema":2}','duplicate control record key'),
                  ('{"number":1e999}','non-finite control record number'),
                  ('['*65+'0'+']'*65,'nesting exceeds 64 levels')]
        for raw,reason in fixtures:
            with self.subTest(reason=reason):
                control.write_text(raw)
                result=self.cli('uninstall','prepare','--review',control,
                    '--owned-root',self.root,'--transaction',tx,code=1)
                self.assertIn(reason,result.stderr)
                self.assertFalse(tx.exists());self.assertEqual(control.read_text(),raw)
        with control.open('wb')as out:out.truncate((16<<20)+1)
        result=self.cli('uninstall','prepare','--review',control,
            '--owned-root',self.root,'--transaction',tx,code=1)
        self.assertIn('control record too large',result.stderr)
        self.assertFalse(tx.exists())

    def test_uninstall_cli_keeps_explicit_data_and_inventory_guards(self):
        installed,backup,legacy=self.uninstall_fixture()
        review=self.root/'review.json';tx=self.root/'data-transaction'
        self.strict_review(installed,backup,review,
                           extra=('--quarantine-data','disk.pnsc','--quarantine-data','homework.tns'))
        record=json.loads(review.read_text())
        self.assertFalse(record['default_container_retained'])
        self.assertEqual(record['data_candidates'],['disk.pnsc','homework.tns'])
        prepared=json.loads(self.cli('uninstall','prepare','--review',review,
            '--owned-root',installed,'--transaction',tx).stdout)
        args=['--owned-root',installed,'--transaction',tx,
              '--expected-plan-sha256',prepared['expected_plan_sha256']]
        note=installed/'homework.tns';note.write_bytes(b'new user edit')
        self.cli('uninstall','apply',*args,code=1)
        self.assertEqual(note.read_bytes(),b'new user edit')
        self.assertTrue((installed/'Launcher.tns').exists())
        self.assertEqual((backup/'container.pnsc').read_bytes(),self.original)

    def test_import_samples_cli_remains_available_and_never_replaces_user_file(self):
        pack=self.root/'pack';pack.mkdir();docs=self.root/'Documents';docs.mkdir()
        body=b'*TIMLP actual small host fixture';copy=b'original list'
        name='en__sample000001.tns';(pack/name).write_bytes(body)
        (pack/'COPYSAMPLES.txt').write_bytes(copy)
        digest=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
        (pack/'MANIFEST.json').write_text(json.dumps(dict(schema='si34-original-sample-export/1',
            operation='host-only-export',selected_locales=['en'],original_copy_manifest=digest(copy),
            documents=[dict(export_name=name,source_member='locales/en/sample000001.tns',
                            locale='en',suggested_document_name='Examples.tns',**digest(body))])))
        result=json.loads(self.cli('import-samples',pack,docs,'--locale','en').stdout)
        self.assertEqual(result['imported'],1)
        target=docs/'Examples.tns';target.write_bytes(b'user edited document')
        before=m.signature(target.stat())
        again=json.loads(self.cli('import-samples',pack,docs,'--locale','en').stdout)
        self.assertEqual(again['skipped_existing'],1)
        self.assertEqual(target.read_bytes(),b'user edited document')
        self.assertEqual(m.signature(target.stat()),before)
    def test_identity_conflict_and_strict_corruption_leave_original_and_no_destination(self):
        with self.assertRaises(ValueError):m.backup(self.source,self.root/'wrong',OTHER)
        self.assertFalse((self.root/'wrong').exists());self.assert_source()
        with self.source.open('r+b')as f:f.seek(2048+128);f.write(b'!')
        corrupted=self.source.read_bytes()
        with self.assertRaises(ValueError):m.backup(self.source,self.root/'corrupt',UUID)
        self.assertEqual(self.source.read_bytes(),corrupted);self.assertFalse((self.root/'corrupt').exists())
    def test_existing_target_and_target_race_never_replace(self):
        dest=self.root/'existing';dest.mkdir();(dest/'keep').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):m.backup(self.source,dest,UUID)
        self.assertEqual((dest/'keep').read_bytes(),b'keep')
        target=self.root/'race'
        def race(event):
            if event=='before_publish':target.mkdir();(target/'keep').write_bytes(b'race')
        with self.assertRaises(FileExistsError):m.backup(self.source,target,UUID,_hook=race)
        self.assertEqual((target/'keep').read_bytes(),b'race');self.assert_source()
    def test_symlink_input_ancestor_destination_and_FIFO_refused(self):
        link=self.root/'link';link.symlink_to(self.source)
        with self.assertRaises(OSError):m.inspect(link,UUID)
        alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):m.backup(alias/'disk.pnsc',self.root/'bad',UUID)
        with self.assertRaises(OSError):m.backup(self.source,alias/'bad',UUID)
        destination=self.root/'destination';destination.symlink_to(self.root/'missing')
        with self.assertRaises(FileExistsError):m.backup(self.source,destination,UUID)
        fifo=self.root/'fifo';os.mkfifo(fifo)
        with self.assertRaises(ValueError):m.inspect(fifo,UUID)
        self.assert_source()
    def test_advisory_writer_lock_and_uncooperative_content_change(self):
        with self.source.open('r+b')as writer:
            fcntl.flock(writer,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):m.backup(self.source,self.root/'locked',UUID)
        def mutate(event):
            if event=='before_publish':
                with self.source.open('r+b')as f:f.seek(m.OVERHEAD);f.write(b'R')
        with self.assertRaises(ValueError):m.backup(self.source,self.root/'changed',UUID,_hook=mutate)
        self.assertFalse((self.root/'changed').exists())
        self.assertEqual(self.source.read_bytes()[m.OVERHEAD:m.OVERHEAD+1],b'R')
    def test_same_byte_source_replacement_is_identity_change(self):
        def replace(event):
            if event=='before_publish':
                twin=self.root/'twin';twin.write_bytes(self.original);os.replace(twin,self.source)
        with self.assertRaises(ValueError):m.backup(self.source,self.root/'changed',UUID,_hook=replace)
        self.assertFalse((self.root/'changed').exists());self.assertEqual(self.source.read_bytes(),self.original)
    def test_ancestor_replacement_is_rejected(self):
        parent=self.root/'inputs';parent.mkdir();moved=parent/'disk.pnsc';self.source.rename(moved)
        def swap(event):
            if event=='before_publish':
                parent.rename(self.root/'retained');parent.mkdir();(parent/'disk.pnsc').write_bytes(self.original)
        with self.assertRaises(ValueError):m.backup(moved,self.root/'copy',UUID,_hook=swap)
        self.assertFalse((self.root/'copy').exists());self.assertEqual((self.root/'retained/disk.pnsc').read_bytes(),self.original)
    def test_backup_tamper_wrong_identity_and_manifest_race(self):
        b=self.backup()
        with self.assertRaises(ValueError):m.restore(b,self.root/'wrong',OTHER)
        def mutate(event):
            if event=='before_publish':
                p=b/'MANIFEST.json';v=json.loads(p.read_text());v['identity']['sectors']=7;p.write_text(json.dumps(v))
        with self.assertRaises(ValueError):m.restore(b,self.root/'race',UUID,_hook=mutate)
        self.assertFalse((self.root/'race').exists())
        with (b/'container.pnsc').open('r+b')as f:f.seek(30000);f.write(b'X')
        with self.assertRaises(ValueError):m.restore(b,self.root/'tampered',UUID)
        self.assert_source()
    def test_parent_fsync_failure_retains_complete_published_package(self):
        original=m.os.fsync;parent_id=m.identity(os.stat(self.root));dest=self.root/'uncertain'
        def fail(fd):
            if m.identity(os.fstat(fd))==parent_id:raise OSError(5,'simulated parent fsync error')
            return original(fd)
        with patch.object(m.os,'fsync',fail):
            with self.assertRaises(m.PublishedError):m.backup(self.source,dest,UUID)
        self.assertEqual(set(p.name for p in dest.iterdir()),{'container.pnsc','MANIFEST.json'})
        self.assertEqual((dest/'container.pnsc').read_bytes(),self.original)
        m.restore(dest,self.root/'recover-after-error',UUID);self.assert_source()
    def test_prepublication_io_failure_has_no_public_artifact(self):
        original=m.write_all;calls=0
        def fail(fd,data):
            nonlocal calls;calls+=1
            if calls==2:raise OSError(28,'simulated ENOSPC')
            return original(fd,data)
        with patch.object(m,'write_all',fail):
            with self.assertRaises(OSError):m.backup(self.source,self.root/'full',UUID)
        self.assertFalse((self.root/'full').exists());self.assert_source()
    def test_process_death_before_and_after_atomic_publication(self):
        for point,published in [('copied',False),('validated',False),('before_publish',False),('after_publish',True)]:
            dest=self.root/('crash-'+point)
            code='''import importlib.util,os,sys
from pathlib import Path
s=importlib.util.spec_from_file_location('manage',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def hook(event):
 if event==sys.argv[5]:os._exit(74)
m.backup(sys.argv[2],sys.argv[3],sys.argv[4],_hook=hook)
'''
            r=subprocess.run([sys.executable,'-c',code,str(ROOT/'tools/si34_manage.py'),str(self.source),str(dest),UUID,point],capture_output=True,text=True,timeout=30)
            self.assertEqual(r.returncode,74,r.stderr);self.assertEqual(dest.exists(),published)
            if published:m.restore(dest,self.root/'post-crash-restored',UUID)
            self.assert_source()
    def test_uninstall_is_plan_only_with_retained_data_and_no_import_claim(self):
        installed=self.root/'installed';installed.mkdir();container=installed/'disk.pnsc';container.write_bytes(self.original)
        (installed/'Launcher.tns').write_bytes(b'program');(installed/'resource.pnrs.tns').write_bytes(b'sidecar')
        users=installed/'user-files';users.mkdir();(users/'work.tns').write_bytes(b'precious')
        b=self.backup();before=m.inventory(installed);dest=self.root/'UNINSTALL.json'
        m.uninstall_plan(installed,'disk.pnsc',b,dest,UUID,programs=['Launcher.tns'],preserve=['user-files'])
        plan=json.loads(dest.read_text());self.assertEqual(plan['actions_executed'],[])
        self.assertEqual({x['name']for x in plan['retained_files']},{'disk.pnsc','resource.pnrs.tns','user-files/work.tns'})
        self.assertFalse(plan['resource_sidecars_imported_into_inner_filesystem']);self.assertEqual(m.inventory(installed),before)
        for bad in ('disk.pnsc','user-files/work.tns'):
            with self.assertRaises(ValueError):m.uninstall_plan(installed,'disk.pnsc',b,self.root/'bad-plan',UUID,programs=[bad],preserve=['user-files'])
        self.assertFalse((self.root/'bad-plan').exists())
    def test_uninstall_inventory_mutation_refuses_publication(self):
        installed=self.root/'installed';installed.mkdir();(installed/'disk.pnsc').write_bytes(self.original)
        b=self.backup()
        def change(event):
            if event=='before_publish':(installed/'new-user.tns').write_bytes(b'user')
        with self.assertRaises(ValueError):m.uninstall_plan(installed,'disk.pnsc',b,self.root/'plan',UUID,_hook=change)
        self.assertFalse((self.root/'plan').exists());self.assertEqual((installed/'new-user.tns').read_bytes(),b'user')

    def test_staged_file_tamper_is_rejected_before_publication(self):
        for target in ('container.pnsc','MANIFEST.json'):
            dest=self.root/('tamper-'+target)
            def change(event):
                if event=='before_publish':
                    stage=next(self.root.glob('.pnst-stage-*'))
                    with (stage/target).open('ab')as f:f.write(b'tamper')
            with self.assertRaises(ValueError):m.backup(self.source,dest,UUID,_hook=change)
            self.assertFalse(dest.exists());self.assert_source()
    def test_staged_symlink_and_extra_file_are_rejected(self):
        for kind in ('symlink','extra'):
            def change(event):
                if event=='before_publish':
                    stage=next(self.root.glob('.pnst-stage-*'))
                    if kind=='symlink':
                        (stage/'MANIFEST.json').unlink();(stage/'MANIFEST.json').symlink_to(self.payload)
                    else:(stage/'unexpected').write_bytes(b'unbound')
            with self.assertRaises((ValueError,OSError)):m.backup(self.source,self.root/kind,UUID,_hook=change)
            self.assertFalse((self.root/kind).exists());self.assert_source()
    def test_postpublication_name_replacement_is_reported_without_removing_artifacts(self):
        dest=self.root/'published';moved=self.root/'published-original'
        def change(event):
            if event=='after_publish':dest.rename(moved);dest.mkdir();(dest/'foreign').write_bytes(b'keep')
        with self.assertRaises(m.PublishedError):m.backup(self.source,dest,UUID,_hook=change)
        self.assertEqual((dest/'foreign').read_bytes(),b'keep')
        self.assertEqual((moved/'container.pnsc').read_bytes(),self.original);self.assert_source()
    def test_postpublication_input_change_retains_pinned_outputs_and_reports_failure(self):
        backup=self.backup()
        def mutate_source(event):
            if event=='after_publish':
                with self.source.open('r+b')as f:f.seek(m.OVERHEAD);f.write(b'R')
        destination=self.root/'pinned-backup'
        with self.assertRaises(m.PublishedError):m.backup(self.source,destination,UUID,_hook=mutate_source)
        self.assertEqual((destination/'container.pnsc').read_bytes(),self.original)
        self.assertEqual(self.source.read_bytes()[m.OVERHEAD:m.OVERHEAD+1],b'R')
        def mutate_manifest(event):
            if event=='after_publish':
                with (backup/'MANIFEST.json').open('ab')as f:f.write(b' ')
        restored=self.root/'pinned-restore'
        with self.assertRaises(m.PublishedError):m.restore(backup,restored,UUID,_hook=mutate_manifest)
        self.assertEqual((restored/'container.pnsc').read_bytes()[m.OVERHEAD+3*2048:m.OVERHEAD+4*2048],b'A'*2048)
        installed=self.root/'installed';installed.mkdir();(installed/'disk.pnsc').write_bytes(self.original)
        # Whitespace modification leaves valid JSON; the next command pins it
        # afresh and rejects the independent post-publication inventory change.
        def mutate_inventory(event):
            if event=='after_publish':(installed/'new-user.tns').write_bytes(b'keep')
        plan=self.root/'plan.json'
        with self.assertRaises(m.PublishedError):m.uninstall_plan(installed,'disk.pnsc',backup,plan,UUID,_hook=mutate_inventory)
        self.assertEqual(json.loads(plan.read_text())['actions_executed'],[])
        self.assertEqual((installed/'new-user.tns').read_bytes(),b'keep')
    def test_all_recognized_container_files_are_retained(self):
        root=self.root/'installed';root.mkdir();(root/'disk.pnsc').write_bytes(self.original)
        (root/'other-data.tns').write_bytes(self.original);backup=self.backup()
        with self.assertRaises(ValueError):m.uninstall_plan(root,'disk.pnsc',backup,self.root/'plan',UUID,programs=['other-data.tns'])
        self.assertFalse((self.root/'plan').exists())
    def test_uninstall_root_preserve_rejects_direct_and_nested_programs(self):
        root=self.root/'installed';root.mkdir();(root/'nested').mkdir()
        (root/'disk.pnsc').write_bytes(self.original)
        (root/'notes.tns').write_bytes(b'user notes')
        (root/'nested'/'exercise.tns').write_bytes(b'nested user notes')
        backup=self.backup()
        self.assertEqual(m.check_backup(backup,UUID)['verification']['native_strict']['result'],0)
        sources=[p for parent in (root,backup)for p in parent.rglob('*')if p.is_file()]
        before={str(p):p.read_bytes()for p in sources}
        for index,program in enumerate(('notes.tns','nested/exercise.tns')):
            plan=self.root/('conflicting-plan-'+str(index)+'.json')
            with self.subTest(program=program),self.assertRaisesRegex(
                    ValueError,'program removal conflicts with retained container/user data'):
                m.uninstall_plan(root,'disk.pnsc',backup,plan,UUID,
                                 programs=[program],preserve=['.'])
            self.assertFalse(plan.exists())
            self.assertEqual({str(p):p.read_bytes()for p in sources},before)
            self.assert_source()

    def test_uninstall_root_preserve_allows_review_with_no_removals(self):
        root=self.root/'installed';root.mkdir();(root/'nested').mkdir()
        (root/'disk.pnsc').write_bytes(self.original)
        (root/'notes.tns').write_bytes(b'user notes')
        (root/'nested'/'exercise.tns').write_bytes(b'nested user notes')
        backup=self.backup();plan=self.root/'preserve-all.json'
        sources=[p for parent in (root,backup)for p in parent.rglob('*')if p.is_file()]
        before={str(p):p.read_bytes()for p in sources}
        result=m.uninstall_plan(root,'disk.pnsc',backup,plan,UUID,preserve=['.'])
        record=json.loads(plan.read_text())
        self.assertEqual(result['actions_executed'],[])
        self.assertEqual(record['removal_candidates'],[])
        self.assertEqual({r['name']for r in record['retained_files']},
                         {'disk.pnsc','notes.tns','nested/exercise.tns'})
        self.assertEqual(record['explicit_preserve_paths'],['.','disk.pnsc'])
        self.assertFalse(record['deletion_implemented'])
        self.assertEqual({str(p):p.read_bytes()for p in sources},before)
        self.assert_source()

    def test_uninstall_same_byte_identity_replacement_is_change(self):
        root=self.root/'installed';root.mkdir();(root/'disk.pnsc').write_bytes(self.original)
        file=root/'user.tns';file.write_bytes(b'user');backup=self.backup()
        def replace(event):
            if event=='before_publish':
                replacement=self.root/'replacement';replacement.write_bytes(b'user');os.replace(replacement,file)
        with self.assertRaises(ValueError):m.uninstall_plan(root,'disk.pnsc',backup,self.root/'plan',UUID,_hook=replace)
        self.assertFalse((self.root/'plan').exists());self.assertEqual(file.read_bytes(),b'user')
    def test_check_does_not_claim_historical_sector_or_inner_filesystem_integrity(self):
        with self.source.open('r+b')as f:f.seek(m.OVERHEAD+2048);f.write(b'unknown historical damage')
        before=self.source.read_bytes();result=m.inspect(self.source,UUID)
        self.assertEqual(result['verification']['native_strict']['result'],0)
        self.assertFalse(result['inner_filesystem_integrity_verified'])
        self.assertFalse(result['historical_logical_data_checksums_verified'])
        self.assertEqual(self.source.read_bytes(),before)
    def test_source_and_destination_on_different_filesystems(self):
        other=Path('/dev/shm')
        if not other.is_dir() or os.stat(other).st_dev==os.stat(self.root).st_dev:
            self.skipTest('independent tmpfs not available')
        with tempfile.TemporaryDirectory(dir=other)as root:
            dest=Path(root)/'backup';m.backup(self.source,dest,UUID)
            self.assertEqual((dest/'container.pnsc').read_bytes(),self.original)
            m.restore(dest,self.root/'restored-other-filesystem',UUID)
        self.assert_source()

    def test_backup_check_rejects_contradictory_verification_receipt(self):
        backup=self.backup();checked=m.check_backup(backup,UUID)
        self.assertEqual(checked['verification']['native_strict']['last_txid'],2)
        path=backup/'MANIFEST.json';manifest=json.loads(path.read_text());manifest['verification']['logical_data']['sha256']='0'*64
        path.write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):m.check_backup(backup,UUID)
        with self.assertRaises(ValueError):m.restore(backup,self.root/'inconsistent',UUID)
        self.assertFalse((self.root/'inconsistent').exists());self.assert_source()

    def test_whole_staging_directory_swap_never_publishes_or_cleans_foreign_name(self):
        destination=self.root/'destination';original_stage=self.root/'original-stage';replacement=[]
        fds=len(os.listdir('/proc/self/fd'))
        def swap(event):
            if event=='before_publish':
                path=next(self.root.glob('.pnst-stage-*'));path.rename(original_stage)
                path.mkdir();(path/'foreign').write_bytes(b'keep');replacement.append(path)
        with self.assertRaisesRegex(ValueError,'staging directory name/identity changed'):
            m.backup(self.source,destination,UUID,_hook=swap)
        self.assertFalse(destination.exists());self.assertEqual(len(os.listdir('/proc/self/fd')),fds)
        self.assertEqual((original_stage/'container.pnsc').read_bytes(),self.original)
        self.assertEqual((replacement[0]/'foreign').read_bytes(),b'keep');self.assert_source()
    def test_cleanup_error_releases_fds_without_masking_native_rejection(self):
        fds=len(os.listdir('/proc/self/fd'))
        with patch.object(m.os,'unlink',side_effect=OSError(5,'cleanup failure')):
            with self.assertRaisesRegex(ValueError,'native strict recovery rejected copy'):
                m.backup(self.source,self.root/'bad',OTHER)
        self.assertEqual(len(os.listdir('/proc/self/fd')),fds)
        self.assertFalse((self.root/'bad').exists());self.assert_source()

if __name__=='__main__':unittest.main()

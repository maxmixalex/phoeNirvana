"""Small independent filesystem fixtures; no project/device/ARM execution."""
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

TOOL = Path(__file__).resolve().parents[1] / 'tools/checkpoint.py'
spec = importlib.util.spec_from_file_location('checkpoint', TOOL)
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='checkpoint-fixture-', dir='/tmp')
        self.root = Path(self.temp.name)
        self.a, self.b = self.root/'one', self.root/'two'
        self.a.write_bytes(b'checkpoint\x00payload\xff' * 517)
        self.b.write_bytes(self.a.read_bytes())
        self.a.chmod(0o755)
        self.b.chmod(0o640)
        self.plan = self.root/'plan.json'
        self.archive = self.root/'pack.tar.xz'
        self.manifest = self.root/'pack.manifest.json'
        self.dest = self.root/'restored'
        self.write_plan()

    def tearDown(self):
        self.temp.cleanup()

    def write_plan(self, rows=None):
        self.plan.write_text(json.dumps({'files': rows if rows is not None else [
            {'source':str(self.a),'path':'bin/first','classification':'source'},
            {'source':str(self.b),'path':'data/second','classification':'evidence'}]}))

    def pack(self):
        return cp.pack(self.plan, self.archive, self.manifest)

    def members(self):
        with tarfile.open(self.archive, 'r:xz') as t:
            return [(i, t.extractfile(i).read()) for i in t]

    def changed_archive(self, rows):
        out = self.root/'modified.tar.xz'
        with tarfile.open(out, 'w:xz', format=tarfile.USTAR_FORMAT) as t:
            for i, data in rows:
                t.addfile(i, io.BytesIO(data) if i.isreg() else None)
        return out

    def test_dedup_complete_restore_and_modes_cli(self):
        p=subprocess.run([sys.executable,str(TOOL),'pack','--plan',str(self.plan),
                          '--output',str(self.archive),'--manifest',str(self.manifest)],
                         capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        result=json.loads(p.stdout)
        self.assertEqual(result['files'],2)
        self.assertEqual(result['logical_bytes'],2*self.a.stat().st_size)
        self.assertEqual(result['unique_bytes'],self.a.stat().st_size)
        rows=self.members()
        self.assertEqual(len(rows),3)
        self.assertEqual(sum(i.name.startswith('objects/') for i,d in rows),1)
        self.assertEqual(next(d for i,d in rows if i.name=='manifest.json'),self.manifest.read_bytes())
        # Run the archived tool itself, after treating it as trusted source for this fixture.
        helper=self.root/'restore.py'
        helper.write_bytes(next(d for i,d in rows if i.name=='restore.py'))
        p=subprocess.run([sys.executable,str(helper),'restore','--archive',str(self.archive),
                          '--dest',str(self.dest)],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        for path,source,mode in [('bin/first',self.a,0o755),('data/second',self.b,0o640)]:
            self.assertEqual((self.dest/path).read_bytes(),source.read_bytes())
            self.assertEqual((self.dest/path).stat().st_mode&0o777,mode)
        self.assertEqual(cp.verify(self.archive)['unique_objects'],1)
        with self.assertRaises(cp.CheckpointError): cp.verify(self.archive,self.dest)

    def test_helper_is_not_stored_twice_when_in_plan(self):
        self.write_plan([{'source':str(TOOL),'path':'tools/checkpoint.py','classification':'source'}])
        self.pack()
        self.assertEqual([i.name for i,d in self.members()],['manifest.json','restore.py'])
        cp.verify(self.archive,self.dest)
        self.assertEqual((self.dest/'tools/checkpoint.py').read_bytes(),TOOL.read_bytes())

    def test_bad_logical_paths_rejected_before_restore(self):
        self.pack()
        original=self.members()
        for name in ['../escape','/absolute','a/../escape','a//b','C:/escape','a\\escape']:
            with self.subTest(name=name):
                rows=list(original)
                m=json.loads(rows[0][1]);m['files'][0]['path']=name
                b=json.dumps(m).encode();rows[0]=(cp.info('manifest.json',len(b)),b)
                archive=self.changed_archive(rows)
                with self.assertRaises(cp.CheckpointError): cp.verify(archive,self.dest)
                self.assertFalse(self.dest.exists())

    def test_links_duplicates_unknown_and_corrupt_objects_rejected(self):
        self.pack()
        original=self.members()
        cases=[]
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):
            i=tarfile.TarInfo('objects/'+'a'*64);i.type=kind;i.linkname='../outside'
            cases.append(original+[(i,b'')])
        cases.append(original+[original[-1]])
        cases.append(original+[(cp.info('objects/'+'b'*64,1),b'x')])
        cases.append(original[:-1])
        corrupt=list(original);i,b=corrupt[-1];corrupt[-1]=(i,bytes([b[0]^1])+b[1:]);cases.append(corrupt)
        for rows in cases:
            with self.subTest(last=rows[-1][0].name):
                with self.assertRaises(cp.CheckpointError): cp.verify(self.changed_archive(rows),self.dest)
                self.assertFalse(self.dest.exists())

    def test_nonzero_after_end_marker_rejected(self):
        self.pack()
        raw=lzma.decompress(self.archive.read_bytes())
        out=self.root/'trailing.tar.xz';out.write_bytes(lzma.compress(raw+b'not-an-object'))
        with self.assertRaises(cp.CheckpointError): cp.verify(out,self.dest)
        self.assertFalse(self.dest.exists())

    def test_input_symlink_and_parent_symlink_refused(self):
        link=self.root/'link';link.symlink_to(self.a)
        parent=self.root/'parent';parent.symlink_to(self.root,target_is_directory=True)
        for source in (link,parent/'one'):
            self.write_plan([{'source':str(source),'path':'one','classification':'input'}])
            with self.assertRaises((cp.CheckpointError,OSError)): self.pack()
            self.assertFalse(self.archive.exists())

    def test_changing_source_refused_without_published_outputs(self):
        real=cp.inspect_source
        visits=0
        def changed(path):
            nonlocal visits
            if Path(path)==self.a:
                visits+=1
                if visits==2:self.a.write_bytes(b'changed after initial hashing')
            return real(path)
        with mock.patch.object(cp,'inspect_source',side_effect=changed):
            with self.assertRaises(cp.CheckpointError):self.pack()
        self.assertFalse(self.archive.exists())
        self.assertFalse(self.manifest.exists())

    def test_existing_outputs_are_never_replaced(self):
        self.archive.write_bytes(b'original')
        with self.assertRaises(cp.CheckpointError): self.pack()
        self.assertEqual(self.archive.read_bytes(),b'original')


if __name__=='__main__':unittest.main()

"""No-replace file import, failure/retry and pack integrity controls."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from lean.sample_import import import_samples


def digest(body):
    return dict(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())


class SampleImport(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.pack=self.root/'pack';self.pack.mkdir()
        self.docs=self.root/'Documents';self.docs.mkdir();rows=[]
        for index,title in enumerate(('Getting Started.tns','Examples.tns')):
            name=f'en__sample{index:06d}.tns';body=b'*TIMLP'+bytes([index])*40
            (self.pack/name).write_bytes(body)
            rows.append(dict(export_name=name,source_member=f'locales/en/sample{index:06d}.tns',
                             locale='en',suggested_document_name=title,**digest(body)))
        (self.pack/'COPYSAMPLES.txt').write_bytes(b'original list')
        self.manifest=dict(schema='si34-original-sample-export/1',operation='host-only-export',
            selected_locales=['en'],documents=rows,original_copy_manifest=digest(b'original list'))
        self.write_manifest()

    def write_manifest(self):
        (self.pack/'MANIFEST.json').write_text(json.dumps(self.manifest))

    def test_existing_user_document_preserved_and_repeat_adds_nothing(self):
        user=self.docs/'Getting Started.tns';user.write_bytes(b'user-created same-name document')
        inode=user.stat().st_ino
        result=import_samples(self.pack,self.docs)
        self.assertEqual((result['imported'],result['skipped_existing']),(1,1))
        self.assertEqual(user.read_bytes(),b'user-created same-name document')
        self.assertEqual(user.stat().st_ino,inode)
        self.assertEqual((self.docs/'Examples.tns').read_bytes(),(self.pack/'en__sample000001.tns').read_bytes())
        again=import_samples(self.pack,self.docs)
        self.assertEqual((again['imported'],again['skipped_existing']),(0,2))

    def test_interruption_preserves_complete_published_files_and_retry_finishes(self):
        def stop(event):
            if event=='after_file':raise OSError('simulated interruption after first publication')
        with self.assertRaises(OSError):import_samples(self.pack,self.docs,_hook=stop)
        first=self.docs/'Getting Started.tns';before=first.read_bytes()
        self.assertEqual(before,(self.pack/'en__sample000000.tns').read_bytes())
        self.assertFalse((self.docs/'Examples.tns').exists())
        result=import_samples(self.pack,self.docs)
        self.assertEqual((result['imported'],result['skipped_existing']),(1,1))
        self.assertEqual(first.read_bytes(),before)

    def test_case_insensitive_name_and_symlink_are_never_replaced(self):
        user=self.docs/'getting started.TNS';user.write_bytes(b'case variant user content')
        outside=self.root/'outside';outside.write_bytes(b'outside user content')
        (self.docs/'Examples.tns').symlink_to(outside)
        result=import_samples(self.pack,self.docs)
        self.assertEqual(result['imported'],0)
        self.assertEqual(user.read_bytes(),b'case variant user content')
        self.assertEqual(outside.read_bytes(),b'outside user content')
        self.assertTrue((self.docs/'Examples.tns').is_symlink())

    def test_tampered_pack_and_unsafe_titles_fail_before_documents(self):
        self.manifest['documents'][0]['suggested_document_name']='../user.tns';self.write_manifest()
        with self.assertRaises(ValueError):import_samples(self.pack,self.docs)
        self.assertEqual(list(self.docs.iterdir()),[])
        self.manifest['documents'][0]['suggested_document_name']='Getting Started.tns';self.write_manifest()
        (self.pack/'en__sample000001.tns').write_bytes(b'*TIMLP tampered')
        with self.assertRaises(ValueError):import_samples(self.pack,self.docs)
        self.assertEqual(list(self.docs.iterdir()),[])

    def test_racing_user_file_survives(self):
        first=True
        def create(event):
            nonlocal first
            if event=='before_file' and first:
                first=False;(self.docs/'Getting Started.tns').write_bytes(b'user file appeared')
        result=import_samples(self.pack,self.docs,_hook=create)
        self.assertEqual(result['skipped_existing'],1)
        self.assertEqual((self.docs/'Getting Started.tns').read_bytes(),b'user file appeared')


if __name__=='__main__':unittest.main()

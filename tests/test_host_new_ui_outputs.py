"""Byte-level host controls for postrun gates, including source ownership races."""
import copy
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import host_new_ui_outputs as subject
from host_installed_parent_admission import cp15_coverage
from host_installation_storage import committed_events


def audit():
    return [dict(kind='audit-start',schema='legacy-cm-nand-audit/2-mva-runs'),
        dict(kind='mutation-intent',seq=1,row=64,operation='program',write_enabled=True),
        dict(kind='mutation-committed',seq=2,row=64),
        dict(kind='delta-export-complete',dirty_blocks=2,raw_block_bytes=135168),
        dict(kind='summary',seq=3,dirty_blocks=2,program_attempts=1,erase_attempts=0),
        dict(kind='cp15-run-coverage',observed_hooks=0,compressed_hooks=0,run_records=0,pending_hooks=0,
             encoding='mva-u32-step1024-v1',scope='pre-effect-observations-not-confirmed-execution',guest_semantics_changed=False),
        dict(kind='audit-coverage',complete=True,overflow=False)]


class Gates(unittest.TestCase):
    def test_complete_cp15_and_global_sequence(self):
        r=subject.mutation_gate(audit(),{1:0,4:0},[4],cp15_coverage,committed_events)
        self.assertEqual(r['NAND_commits'],1)
    def test_global_gap_even_with_intent_commit_adjacent(self):
        rows=audit();rows[1]['seq']=2;rows[2]['seq']=3;rows[4]['seq']=4
        with self.assertRaisesRegex(ValueError,'global'):subject.mutation_gate(rows,{1:0,4:0},[4],cp15_coverage,committed_events)
    def test_missing_duplicate_or_wrong_footer(self):
        for rows in (audit()[:-1],audit()+[audit()[-1]],audit()):
            if len(rows)==7:rows[4]['program_attempts']=2
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                subject.mutation_gate(rows,{1:0,4:0},[4],cp15_coverage,committed_events)
    def test_dirty_union_and_invalid_row(self):
        with self.assertRaises(ValueError):subject.mutation_gate(audit(),{1:0,5:0},[4],cp15_coverage,committed_events)
        rows=audit();rows[1]['row']=rows[2]['row']=65536
        with self.assertRaises(ValueError):subject.mutation_gate(rows,{1:0,4:0},[4],cp15_coverage,committed_events)
    def test_incomplete_mutation(self):
        rows=audit();del rows[2]
        with self.assertRaises(ValueError):subject.mutation_gate(rows,{1:0,4:0},[4],cp15_coverage,committed_events)
    def test_actual_r45_summary_and_negative_resets_usb(self):
        source=Path(__file__).resolve().parent/'fixtures/new_host_ui/R45-original-summary.json'
        # This is exact previously saved host evidence, never a new execution.
        import hashlib
        data=source.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),'77099d80d2a914f761f009eca27396403273723ef97226dd29cb91425e6e94bf')
        s=json.loads(data);subject.summary_gate(s,52)
        for field,value in [('machine_resets',1),('scheduler_resets',1),('reset_fraction_ns',1),
                            ('halted_exception',0),('usb_actions',[{}]),('unsupported_accesses',True)]:
            with self.subTest(field=field),self.assertRaises(ValueError):subject.summary_gate(dict(s,**{field:value}),52)


class ByteProofs(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_delta_order_and_exact_eof(self):
        p=self.base/'delta'
        def data(indices):return b'PNDELTA1'+struct.pack('<4I',2112,65536,6,len(indices))+b''.join(struct.pack('<I',i)+b'x'*135168 for i in indices)
        p.write_bytes(data([1,4]));row,indices=subject.delta_index(p);self.assertEqual(list(indices),[1,4])
        for raw in (data([1,1]),data([4,1]),data([1024]),data([1])+b'x',data([1])[:-1]):
            p.write_bytes(raw)
            with self.assertRaises(ValueError):subject.delta_index(p)
    def test_materialize_and_full_media_comparison_tiny_geometry(self):
        source=self.base/'source';child=self.base/'child';delta=self.base/'delta'
        source.write_bytes(b'aaaabbbbccccdddd');child.write_bytes(source.read_bytes());delta.write_bytes(b'CCCC')
        source.chmod(0o444);child.chmod(0o444)
        before=subject.pin(child);parent=subject.pin(source);patch_pin=subject.pin(delta)
        with patch.multiple(subject,MEDIA_BYTES=16,BLOCK_BYTES=4,BLOCKS=4):
            final=subject.materialize_owned(child,before,patch_pin,{2:0})
            subject.media_compare(parent,final,patch_pin,{2:0})
        self.assertEqual(child.read_bytes(),b'aaaabbbbCCCCdddd');self.assertEqual(source.read_bytes(),b'aaaabbbbccccdddd')
        self.assertEqual(child.stat().st_mode&0o777,0o444)
    def test_replacement_after_content_pin_never_changes_foreign_mode(self):
        child=self.base/'child';old=self.base/'original';delta=self.base/'delta'
        child.write_bytes(b'original-content');child.chmod(0o444);delta.write_bytes(b'xxxx')
        before=subject.pin(child);d=subject.pin(delta);real=subject.file_read;swapped=False
        def swap(row,*args):
            nonlocal swapped
            result=real(row,*args)
            if row==before and not swapped:
                swapped=True;child.rename(old);child.write_bytes(b'replaced-content');child.chmod(0o600)
            return result
        with patch.multiple(subject,MEDIA_BYTES=16,BLOCK_BYTES=4,BLOCKS=4),patch.object(subject,'file_read',side_effect=swap):
            with self.assertRaisesRegex(ValueError,'replaced'):subject.materialize_owned(child,before,d,{0:0})
        self.assertEqual(child.read_bytes(),b'replaced-content');self.assertEqual(child.stat().st_mode&0o777,0o600)
        self.assertEqual(old.stat().st_mode&0o777,0o444)
    def test_short_write_restores_owned_readonly(self):
        child=self.base/'child';delta=self.base/'delta';child.write_bytes(bytes(16));child.chmod(0o444);delta.write_bytes(b'abcd')
        before=subject.pin(child);d=subject.pin(delta)
        with patch.multiple(subject,MEDIA_BYTES=16,BLOCK_BYTES=4,BLOCKS=4),patch.object(subject.os,'pwrite',return_value=0):
            with self.assertRaisesRegex(ValueError,'short child write'):subject.materialize_owned(child,before,d,{1:0})
        self.assertEqual(child.stat().st_mode&0o777,0o444)
    def test_changed_untouched_media_block_is_rejected(self):
        source=self.base/'source';child=self.base/'child';delta=self.base/'delta'
        source.write_bytes(b'aaaabbbbccccdddd');child.write_bytes(b'xxxxbbbbCCCCdddd');delta.write_bytes(b'CCCC')
        with patch.multiple(subject,MEDIA_BYTES=16,BLOCK_BYTES=4,BLOCKS=4):
            with self.assertRaisesRegex(ValueError,'source plus'):
                subject.media_compare(subject.pin(source),subject.pin(child),subject.pin(delta),{2:0})

if __name__=='__main__':unittest.main()

import copy
import gzip
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import cx64_cold_evidence as e
import execute_cx64_cold as runner
import verify_cx64_original_baseline as baseline


def delta(records, trailer=b''):
    return (b'PNDELTA1'+struct.pack('<4I',e.PAGE,e.PAGES,e.LOG,len(records))+
            b''.join(struct.pack('<I',i)+data for i,data in records)+trailer)


def audit_rows():
    return [dict(kind='audit-start',schema='cx64-nand-audit/1-mva-runs'),
        dict(kind='mutation-intent',seq=1,operation='program',row=2,column=0,block=0,
             raw_offset=2*e.PAGE,bytes=4,write_enabled=True),
        dict(kind='mutation-committed',seq=2,row=2,value=0x10),
        dict(kind='summary',seq=3,program_attempts=1,erase_attempts=0,dirty_blocks=1),
        dict(kind='cp15-write-site',count=7),
        dict(kind='cp15-write-run',encoding='mva-u32-step1024-v1',insn=0xee080f37,
             stride=1024,count=2,first_value=0,last_value=1024,observation='pre-effect-hook'),
        dict(kind='cp15-run-coverage',pending_hooks=0,run_records=1,compressed_hooks=2,observed_hooks=9),
        dict(kind='delta-export-complete',dirty_blocks=1,raw_block_bytes=e.BLOCK),
        dict(kind='audit-coverage',complete=True,overflow=False,maximum_sites_per_map=65536)]


class ColdEvidence(unittest.TestCase):
    def test_delta_exact_order_and_extent(self):
        records=[(0,b'A'*e.BLOCK),(e.BLOCKS-1,b'B'*e.BLOCK)]
        self.assertEqual(list(e.delta_records(io.BytesIO(delta(records)))),records)

    def test_delta_duplicate_outside_truncated_and_trailing_reject(self):
        block=b'A'*e.BLOCK
        for data in (delta([(2,block),(2,block)]),delta([(e.BLOCKS,block)]),
                     delta([(1,block)])[:-1],delta([],b'x')):
            with self.subTest(bytes=len(data)), self.assertRaises(ValueError):
                list(e.delta_records(io.BytesIO(data)))

    def test_owned_media_application_matches_full_hash_and_preserves_delta(self):
        with tempfile.TemporaryDirectory() as d, patch.multiple(e,BLOCK=16,BLOCKS=2,MEDIA_BYTES=32):
            p=Path(d);media=p/'synthetic-owned';change=p/'synthetic-delta'
            media.write_bytes(b'A'*16+b'B'*16);media.chmod(0o444)
            change.write_bytes(delta([(1,b'C'*16)]));before=change.read_bytes()
            expected=e.delta_identity(media,change)
            self.assertEqual(expected['final_sha256'],e.digest(b'A'*16+b'C'*16))
            got=e.apply_validated_delta(media,change,expected)
            self.assertEqual(got['sha256'],expected['final_sha256'])
            self.assertFalse(media.stat().st_mode&0o222);self.assertEqual(change.read_bytes(),before)
            with self.assertRaises(ValueError):e.apply_validated_delta(media,change,expected)

    def test_audit_matching_mutations_and_lossless_cp15(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'audit';p.write_text('\n'.join(map(json.dumps,audit_rows())))
            got=e.audit(p,dict(dirty_blocks=[dict(index=0,sha256='fixture')]))
            self.assertEqual((got['intents'],got['commits'],got['CP15_pre_effect_hooks']),(1,1,9))

    def test_audit_rejects_loss_and_wrong_commit(self):
        variants=[]
        for row,key,value in ((2,'row',3),(2,'value',0xd0),(3,'seq',4),(6,'observed_hooks',10),
                              (6,'pending_hooks',1),(8,'complete',False),(8,'overflow',True),
                              (5,'last_value',2048),(1,'write_enabled',False)):
            rows=copy.deepcopy(audit_rows());rows[row][key]=value;variants.append(rows)
        variants += [audit_rows()[:-1],audit_rows()+[dict(kind='host-bootorder-mutation')]]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'audit'
            for i,rows in enumerate(variants):
                p.write_text('\n'.join(map(json.dumps,rows)))
                with self.subTest(case=i),self.assertRaises(ValueError):
                    e.audit(p,dict(dirty_blocks=[dict(index=0,sha256='fixture')]))

    def test_synthetic_overlay_reconstruction_copies_no_cpu_header(self):
        # Tiny host fixture exercises the actual streaming writer, exclusive
        # create, full hash and unchanged-source check. It is not NAND/guest.
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);factory=p/'synthetic-factory';snap=p/'synthetic-snapshot.gz';out=p/'synthetic-output'
            factory.write_bytes(b'A'*16+b'B'*16)
            head=struct.pack('<II',0xcafebee0,0x504e0005)
            head += baseline.BOOT1_PATH.encode().ljust(512,b'\0')
            head += baseline.FLASH_PATH.encode().ljust(512,b'\0')
            nand=bytearray(4232);struct.pack_into('<BBHB3xI',nand,0,0xec,0xa1,2112,6,65536);nand[50]=1
            snap.write_bytes(gzip.compress(head+nand+b'C'*16+b'TAIL',mtime=0))
            expected=b'A'*16+b'C'*16
            with patch.multiple(e,BLOCK=16,BLOCKS=2,MEDIA_BYTES=32,MEDIA_SHA=e.digest(expected),
                                SERIALIZED_CPU_AND_DEVICES=4):
                got=e.reconstruct(factory,snap,out,[dict(block=1,sha256=e.digest(b'C'*16),different_from_base=True)])
                self.assertEqual(out.read_bytes(),expected)
                self.assertFalse(got['snapshot_emitted_or_converted'])
                self.assertEqual(factory.read_bytes(),b'A'*16+b'B'*16)
                self.assertFalse(out.stat().st_mode&0o222)
                with self.assertRaises(ValueError):e.reconstruct(factory,snap,out,[])

    def test_snapshot_old_header_rejected_before_memory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'synthetic-old.gz'
            p.write_bytes(gzip.compress(struct.pack('<II',0xcafebee0,0x504e0005)+b'\0'*1024))
            with self.assertRaisesRegex(ValueError,'PN0206'):e.snapshot(p,'/media','/boot1',{}, {})

    def test_snapshot_wrong_tag_rejected_before_memory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'synthetic-other.gz'
            head=struct.pack('<II',0xcafebee0,0x504e0206)+b'/boot1'.ljust(512,b'\0')+b'/media'.ljust(512,b'\0')
            p.write_bytes(gzip.compress(head+struct.pack('<8I',*(e.TAG[:3]+(0x101,)+e.TAG[4:]))))
            with self.assertRaisesRegex(ValueError,'identity'):e.snapshot(p,'/media','/boot1',{}, {})

    def test_space_gate_does_not_create_execution_directory(self):
        with tempfile.TemporaryDirectory() as d, patch.object(runner.shutil,'disk_usage') as usage:
            usage.return_value.free=1400*runner.MIB-1
            with self.assertRaises(ValueError):runner.check_space(Path(d),1400*runner.MIB,'initial')
            self.assertEqual(list(Path(d).iterdir()),[])

    def test_summary_rejects_fault_reset_wrong_identity_and_over_budget(self):
        clean=dict(model='cx',product=0x100,ram_mib=64,sram_bytes=0x20000,
            cx_profile=dict(name='cx31-noncas-features05-r1',format=0x504e0206,
                cold_boot=True,legacy_snapshot_executed=False,hardware_qualified=False),
            stop_reason='guest-time-limit',instructions=123,guest_elapsed_ns=60000000001,
            unsupported_accesses=0,halted_exception=-1,fault_state={'address':0},machine_resets=0,
            timed_key_events=[],timed_touch_events=[],usb_actions=[],usb_actions_started=False,
            pc_watches=[],clock_phase={'continuity_known':True},cx_nand_controller={'known':True})
        e.clean_summary(clean)
        for key,value in (('model','cm-cas'),('product',0x101),('machine_resets',1),
                          ('unsupported_accesses',1),('halted_exception',4),
                          ('instructions',12000000001),('guest_elapsed_ns',1000000000),
                          ('usb_actions_started',True),('stop_reason','wall-time-limit')):
            bad=copy.deepcopy(clean);bad[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):e.clean_summary(bad)

    def test_environment_drops_inherited_model_and_loader_overrides(self):
        with patch.dict(runner.os.environ,{'PN_X':'bad','PNR_X':'bad','LD_LIBRARY_PATH':'bad',
                                         'LD_PRELOAD':'bad','PATH':'/bin'},clear=True):
            self.assertEqual(runner.sanitized_environment({'PN_NAND_READONLY':'1'}),
                             {'PATH':'/bin','PN_NAND_READONLY':'1'})

    def test_request_revalidation_rejects_argv_and_missing_source(self):
        request=dict(schema='cx64-controlled-cold-request/1',tools=runner.source_pins(),
            roles={key:dict(path='/'+key) for key in ('build','components','boot1','fixed_time','original_raw')},
            baseline_directory='/base',source_directory='/source',output='/out',argv=['model'])
        with patch.object(runner,'make_request',return_value=copy.deepcopy(request)):
            self.assertEqual(runner.validate_request(request),request)
            wrong=copy.deepcopy(request);wrong['argv'] += ['--snapshot-in','/historical']
            with self.assertRaises(ValueError):runner.validate_request(wrong)
            wrong=copy.deepcopy(request);wrong['tools'].pop()
            with self.assertRaises(ValueError):runner.validate_request(wrong)

    def test_failure_has_no_accepted_or_candidate_pair(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);request_path=p/'REQUEST.json';request_path.write_text('{}')
            request=dict(tools=runner.source_pins(),media_reconstruction=dict(future_owned_media=str(p/'run/media')))
            with patch.object(runner,'check_space',side_effect=ValueError('initial gate')):
                result=runner.execution_result(request_path,request,p/'run')
            self.assertEqual(result['status'],'NOT_ACCEPTED')
            self.assertIsNone(result['paired_state']);self.assertIsNone(result['checked_candidate_state'])
            self.assertFalse(result['guest_executed']);self.assertFalse(result['model_segment_accepted'])
            self.assertFalse((p/'run').exists())


if __name__=='__main__':unittest.main()

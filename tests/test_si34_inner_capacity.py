"""Explicit counter/ABI fixtures; these tests do not execute ARM queries."""
import copy
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_inner_capacity as c

def fixture(adjusted=5000):
    calls=[{}for _ in range(12)]
    for i in(8,11):calls[i]=dict(entry=hex(c.API),args=c.ARGS,**{'return':0},completed=True,ABI_preserved=True,error=None,mode=16)
    data=bytearray(b'\xa5'*32);data[4]=1
    struct.pack_into('<H',data,8,2048);struct.pack_into('<2I',data,12,max(adjusted-26,0),8192)
    events=[c.lower_event(i,c.LOWER_RETURN,c.SP-4,c.SP-0x48,0,struct.pack('<6I',2048,8192,adjusted,8192-adjusted,7,8))for i in(8,11)]
    queries=[dict(phase=phase,call_index=e['call_index'],output_hex=data.hex(),lower_event=e)for phase,e in
        zip(('after_native_mount_before_inventory','after_complete_inventory'),events)]
    return calls,queries,events,bytes(data)*2,8192

class CapacityControls(unittest.TestCase):
    def test_public_available_is_not_file_subtraction_or_total_reserve(self):
        result=c.validate(*fixture())
        self.assertEqual(result['REL_reported_available_bytes'],4974*2048)
        self.assertEqual(result['lower_adjusted_available_bytes'],5000*2048)
        self.assertEqual(result['adapter_withheld_bytes'],26*2048)
        for k in('inner_allocated_payload_bytes','filesystem_metadata_bytes','total_filesystem_reserved_bytes','physical_NAND_free_bytes'):
            self.assertIsNone(result[k])
        self.assertFalse(result['file_payload_subtracted_to_estimate_free'])

    def test_saturated_zero_preserves_actual_lower_count(self):
        for adjusted in(0,1,25,26):
            r=c.validate(*fixture(adjusted));self.assertEqual(r['REL_reported_available_bytes'],0)
            self.assertEqual(r['adapter_withheld_bytes'],adjusted*2048)

    def test_unknown_words_retained_but_only_proven_capacity_must_be_stable(self):
        args=copy.deepcopy(list(fixture()))
        args[2][1]['words'][4:]=[1234,5678]
        result=c.validate(*args)
        self.assertEqual(result['before_inventory']['lower_unclassified_words'],[7,8])
        self.assertEqual(result['after_inventory']['lower_unclassified_words'],[1234,5678])
        self.assertFalse(result['unclassified_words_compared_for_stability'])
        # Each after-query remains internally consistent, but available
        # capacity changed. This must still fail the before/after condition.
        args[2][1]['words'][2:4]=[4900,3292]
        data=bytearray(args[3]);struct.pack_into('<I',data,32+12,4874)
        args[3]=bytes(data);args[1][1]['output_hex']=bytes(data[32:]).hex()
        with self.assertRaisesRegex(ValueError,'changed native capacity counters'):c.validate(*args)

    def test_wrong_ABI_phase_link_or_bounds_rejected(self):
        mutators=(lambda a:a[0][8].update(ABI_preserved=False),lambda a:a[0][8]['args'].__setitem__(4,c.ARENA+20),
            lambda a:a[1][0].update(call_index=9),lambda a:a[1][1].update(phase='before'),
            lambda a:a[2][0].update(status=1),lambda a:a[2][0].update(fp=c.SP),
            lambda a:a[2][0].update(call_index=True),lambda a:a[2][0]['words'].__setitem__(2,9000),
            lambda a:a[2][0]['words'].__setitem__(3,0),lambda a:a[2][0]['words'].__setitem__(0,4096))
        for mutate in mutators:
            a=copy.deepcopy(list(fixture()));mutate(a)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):c.validate(*a)

    def test_binary_canary_count_and_native_event_closure(self):
        for mode in('canary','padding','short','extra','different_after','public_lower_mismatch'):
            a=copy.deepcopy(list(fixture()));blob=bytearray(a[3])
            if mode=='canary':blob[0]=0
            elif mode=='padding':blob[5]=0
            elif mode=='short':blob.pop()
            elif mode=='extra':a[2].append(copy.deepcopy(a[2][0]))
            elif mode=='different_after':struct.pack_into('<I',blob,32+12,4000)
            else:struct.pack_into('<I',blob,12,5000)
            a[3]=bytes(blob)
            if len(blob)==64:
                for i in range(2):a[1][i]['output_hex']=bytes(blob[32*i:32*i+32]).hex()
            with self.subTest(mode=mode),self.assertRaises(ValueError):c.validate(*a)

    def test_exact_original_slot_and_code_spans(self):
        raw=Path(__file__).resolve().parents[2]/'recovery/inputs/history-entry/history/inputs/CM24.raw'
        if not raw.is_file():self.skipTest('exact original CM24 input unavailable')
        data=raw.read_bytes();proof=c.contract(data)
        self.assertEqual(proof['entry'],0x104caed4);self.assertEqual(proof['slot'],23)
        changed=bytearray(data);changed[c.API-0x10000000]^=1
        with self.assertRaises(ValueError):c.contract(changed)

if __name__=='__main__':unittest.main()

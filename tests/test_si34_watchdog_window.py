"""Pure reader fixtures; no ARM/model execution or native timing evidence."""
import importlib.util
from pathlib import Path
import unittest

P=Path(__file__).resolve().parents[1]/'tools/report_si34_watchdog_window.py'
S=importlib.util.spec_from_file_location('watch_reader',P);M=importlib.util.module_from_spec(S);S.loader.exec_module(M)
NAMES=['native_feed','Watch_loop','legacy_fwrite_return','resident_entry','resident_return_private',
       'common_restored','transfer_return_restored_IF','LOGFS_format_return']
C={'watches':[dict(name=n,pc=0x10000000+4*i,ttbr=0x1153c000 if i in(3,4)else 0xa4004000,
                  opcode=0xe1a00000)for i,n in enumerate(NAMES)]}
ANCHORS=[(0,0),(250,1000000000),(500,2000000000),(1000,5000000000)]
def event(name,step,hit=1):
    spec=next(x for x in C['watches']if x['name']==name);regs=[0]*16;regs[8]=0x13;regs[6]=0xa4004000
    return dict(kind='pc-watch',pc=spec['pc'],opcode=spec['opcode'],ttbr=spec['ttbr'],
                width=4,step=step,hit=hit,cpsr=0x13,registers=regs)
def counts(events):
    return {s['pc']:dict(pc=s['pc'],hits=sum(e['pc']==s['pc']for e in events),records=sum(e['pc']==s['pc']for e in events))for s in C['watches']}
class WindowReaderTests(unittest.TestCase):
    def test_initial_return_is_only_partial(self):
        es=[event('resident_return_private',100),event('common_restored',120),
            event('resident_entry',200),event('resident_return_private',400,2),event('common_restored',420,2)]
        r=M.summarize(es,counts(es),C,ANCHORS,1000)
        self.assertEqual(len(r['complete_recorded_service_intervals']),1)
        self.assertEqual(r['complete_recorded_service_intervals'][0]['instruction_steps'],200)
        self.assertEqual(r['partial_service_intervals'][0]['request'],1537)
        self.assertFalse(r['full_window_maximum_claim_allowed'])
    def test_record_limit_has_exact_total(self):
        es=[event('native_feed',i+1,i+1)for i in range(64)];co=counts(es)
        co[es[0]['pc']]['hits']=65
        r=M.summarize(es,co,C,ANCHORS,1000)
        self.assertTrue(r['any_watch_truncated']);self.assertFalse(r['full_window_maximum_claim_allowed'])
        co[es[0]['pc']]['hits']=64
        self.assertFalse(M.summarize(es,co,C,ANCHORS,1000)['any_watch_truncated'])
    def test_wrong_TTBR_and_opcode_rejected(self):
        for key,value in [('ttbr',0x1153c000),('opcode',0)]:
            e=event('native_feed',10);e[key]=value
            with self.assertRaises(ValueError):M.summarize([e],counts([e]),C,ANCHORS,1000)
    def test_silent_record_loss_rejected(self):
        es=[event('native_feed',10)];co=counts(es);co[es[0]['pc']]['hits']=2
        with self.assertRaises(ValueError):M.summarize(es,co,C,ANCHORS,1000)
    def test_original_IF_restoration_checked(self):
        e=event('transfer_return_restored_IF',10);e['cpsr']=0xd3
        with self.assertRaises(ValueError):M.summarize([e],counts([e]),C,ANCHORS,1000)
    def test_idle_same_step_time_is_not_interpolated(self):
        a=[(0,0),(10,100),(10,300),(20,400)]
        self.assertEqual(M.time_envelope(10,a),[0,400])
        self.assertEqual(M.interval(9,11,a)['elapsed_ns_upper'],400)
if __name__=='__main__':unittest.main()

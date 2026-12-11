"""Continuation metadata tests; all events are explicit host fixtures."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import report_si34_watchdog_window_v2 as V2
from test_si34_watchdog_window import C,ANCHORS,event,counts

class ContinuationReaderTests(unittest.TestCase):
    def test_initial_request_comes_from_new_contract(self):
        c={**C,'initial_inflight_request':1585}
        es=[event('resident_return_private',100),event('common_restored',120),
            event('resident_entry',200),event('resident_return_private',400,2),event('common_restored',420,2)]
        old=V2.V1.summarize(es,counts(es),c,ANCHORS,1000)
        new=V2.summarize(es,counts(es),c,ANCHORS,1000)
        self.assertEqual(old['partial_service_intervals'][0]['request'],1537)
        self.assertEqual(new['partial_service_intervals'][0]['request'],1585)
        self.assertEqual(old['complete_recorded_service_intervals'],new['complete_recorded_service_intervals'])
        self.assertEqual(old['watch_accounting'],new['watch_accounting'])
    def test_no_return_does_not_invent_initial_completion(self):
        c={**C,'initial_inflight_request':1585}
        new=V2.summarize([],counts([]),c,ANCHORS,1000)
        self.assertEqual(new['partial_service_intervals'][0]['request'],1585)
        self.assertEqual(new['partial_service_intervals'][0]['kind'],'initial_request_still_inflight_or_unobserved')
        self.assertFalse(new['full_window_maximum_claim_allowed'])
if __name__=='__main__':unittest.main()

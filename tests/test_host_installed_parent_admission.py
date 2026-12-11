#!/usr/bin/env python3
"""Actual closed R45 input admission and focused host rejection controls."""
import copy
import hashlib
import json
import unittest
from pathlib import Path
from host_evidence_resolver import EvidenceResolver, exact
import host_installed_parent_admission as p

CATALOG=Path("/tmp/phoe-si34-host-admission-evidence-20261209-r1/CATALOG-r10.json")
PARENT_SHA="1d9a377246d728cffb1a3efa8a755cec759a6c78607d953f0fbcd208a8af07d8"
def resolver():
    data=CATALOG.read_bytes()
    return EvidenceResolver(dict(path=str(CATALOG),bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
def parent_pin():
    return next(x["original"] for x in json.loads(CATALOG.read_bytes())["entries"] if x["original"]["sha256"]==PARENT_SHA)

def encoded_audit():
    return [
        dict(kind="audit-start",schema="legacy-cm-nand-audit/2-mva-runs"),
        dict(kind="cp15-write-run",pc_raw=0xa40000a0,insn=0xee080f37,
            first_value=0,stride=1024,count=4194304,last_value=4294966272,
            first_hook_ordinal=1,before_next_event_seq=2,
            encoding="mva-u32-step1024-v1",observation="pre-effect-hook"),
        dict(kind="cp15-run-coverage",observed_hooks=4194304,compressed_hooks=4194304,
            run_records=1,pending_hooks=0,encoding="mva-u32-step1024-v1",
            scope="pre-effect-observations-not-confirmed-execution",guest_semantics_changed=False),
        dict(kind="audit-coverage",complete=True,overflow=False)]

class MutatedJSON:
    """Only a negative-control input view; physical resolver is otherwise real."""
    def __init__(self,base,ref,fn):self.base=base;self.ref=ref;self.fn=fn
    def __getattr__(self,name):return getattr(self.base,name)
    def read_json(self,ref,*args,**kwargs):
        row=self.base.read_json(ref,*args,**kwargs)
        if exact(ref,self.ref):
            row=copy.deepcopy(row);self.fn(row)
        return row

class ParentTests(unittest.TestCase):
    def setUp(self):
        self.r=resolver();self.ref=parent_pin();self.parent=self.r.read_json(self.ref)
    def reject_parent_change(self,fn):
        with self.assertRaises(ValueError):p.parent_observation(MutatedJSON(self.r,self.ref,fn),self.ref)
    def test_actual_closed_parent(self):
        obs=p.parent_observation(self.r,self.ref)
        self.assertFalse(obs["ordinary_execution_admitted"])
        self.assertFalse(obs["runtime_revision_recomputed"])
        self.assertFalse(obs["model_executed"])
        self.assertTrue(obs["first_upload"]["actual_readbacks_verified"])
        self.assertFalse(self.r.finish()["model_executed"])
    def test_parent_not_accepted(self):
        self.reject_parent_change(lambda d:d.update(model_segment_accepted=False))
    def test_parent_failed_process(self):
        self.reject_parent_change(lambda d:d.update(returncode=1))
    def test_parent_forced_stop(self):
        self.reject_parent_change(lambda d:d.update(forced_stop="wall limit"))
    def test_parent_not_clean(self):
        self.reject_parent_change(lambda d:d.update(clean_model_segment=False))
    def test_invocation_argv_disagrees(self):
        with self.assertRaises(ValueError):
            p.parent_observation(MutatedJSON(self.r,self.parent["invocation"],
                lambda d:d["argv"].extend(["--entry","0"])),self.ref)
    def test_revision_reference_disagrees(self):
        revision=self.parent["installed_launcher"]["runtime_revision"]
        with self.assertRaises(ValueError):
            p.parent_observation(MutatedJSON(self.r,revision,
                lambda d:d["new_build"].update(sha256="0"*64)),self.ref)
    def test_actual_cp15_receipt_cannot_be_reused_after_count_change(self):
        self.reject_parent_change(lambda d:d["CP15_audit_coverage"].update(mapped_hooks=-1))
    def test_upload_requires_exact_get_bytes(self):
        tag=self.parent["installed_launcher"];ref=tag["first_upload_result"]
        build=self.r.read_json(tag["build"])
        with self.assertRaises(ValueError):
            p.exact_upload(MutatedJSON(self.r,ref,
                lambda d:d["readbacks"]["candidate"].update(exact=False)),
                ref,tag["build"],tag["completion"],build,tag["runtime_revision"])
    def test_upload_requires_four_completed_actions(self):
        tag=self.parent["installed_launcher"];ref=tag["first_upload_result"]
        build=self.r.read_json(tag["build"])
        with self.assertRaises(ValueError):
            p.exact_upload(MutatedJSON(self.r,ref,
                lambda d:d["summary"]["usb_actions"][0].update(progress=99)),
                ref,tag["build"],tag["completion"],build,tag["runtime_revision"])
    def test_run_encoding_positive(self):
        row=p.cp15_coverage(encoded_audit())
        self.assertTrue(row["passed"]);self.assertEqual(row["compressed_hooks"],4194304)
        self.assertFalse(row["confirmed_instruction_effects"])
    def test_cp15_corruptions(self):
        changes=[
            lambda e:e[1].update(count=True),
            lambda e:e[1].update(stride=2048),
            lambda e:e[1].update(last_value=0),
            lambda e:e[2].update(compressed_hooks=4194303),
            lambda e:e[2].update(pending_hooks=1),
            lambda e:e[2].update(guest_semantics_changed=True),
            lambda e:e[-1].update(overflow=True),
            lambda e:e.append(copy.deepcopy(e[2])),
            lambda e:e.pop(0)]
        for change in changes:
            events=encoded_audit();change(events)
            with self.subTest(change=change):self.assertFalse(p.cp15_coverage(events)["passed"])
    def test_cp15_overlap_and_unknown_operation(self):
        events=encoded_audit();events.insert(2,copy.deepcopy(events[1]))
        self.assertFalse(p.cp15_coverage(events)["passed"])
        events=encoded_audit();events[1]["insn"]=0
        self.assertFalse(p.cp15_coverage(events)["passed"])
    def test_fallback_count_boolean(self):
        events=encoded_audit();events.insert(1,dict(kind="cp15-write-site",count=True))
        self.assertFalse(p.cp15_coverage(events)["passed"])

if __name__=="__main__":unittest.main(verbosity=2)

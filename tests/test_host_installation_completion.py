#!/usr/bin/env python3
"""Actual original completion read plus focused host rejection controls."""
import copy
import hashlib
import json
import unittest
from pathlib import Path
from host_evidence_resolver import EvidenceResolver,exact
import host_installation_completion as c

CATALOG=Path("/tmp/phoe-si34-host-admission-evidence-20261209-r1/CATALOG-r7.json")
COMPLETION_SHA="45c8e8e928255085ce8ebf169ece0db6ddebb5f42e3bfd2073d616796419e43d"
def resolver():
    b=CATALOG.read_bytes()
    return EvidenceResolver(dict(path=str(CATALOG),bytes=len(b),sha256=hashlib.sha256(b).hexdigest()))
def completion_pin():
    return next(x["original"] for x in json.loads(CATALOG.read_bytes())["entries"] if x["original"]["sha256"]==COMPLETION_SHA)

class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.r=resolver();self.ref=completion_pin();self.old=self.r.read_json(self.ref)
        self.anchor_ref=self.old["inputs"]["anchor"];self.anchor=self.r.read_json(self.anchor_ref)
        self.build_ref=self.old["inputs"]["promoter"];self.build=self.r.read_json(self.build_ref)
        self.row=self.old["recovery_chain"][-1]
        self.result=self.r.read_json(self.row["result"])
        self.plan=self.r.read_json(self.row["plan"]);self.inv=self.r.read_json(self.row["invocation"])
    def test_actual_full_recompute(self):
        obs=c.complete(self.r,self.ref)
        self.assertTrue(exact(obs["recomputed_historical_record"],self.old))
        self.assertFalse(obs["runtime_revision_validated"])
        self.assertFalse(obs["ordinary_execution_admitted"])
        self.assertFalse(self.r.finish()["model_executed"])
    def test_recovery_changes_container(self):
        old=self.r.read_json(self.anchor["source"]["old_build"]);new=copy.deepcopy(self.build)
        new["new_container"]["sha256"]="0"*64
        with self.assertRaises(ValueError):c.build_identity(old,new)
    def test_wrong_promoter(self):
        old=self.r.read_json(self.anchor["source"]["old_build"]);new=copy.deepcopy(self.build)
        new["artifact"]["sha256"]="0"*64
        with self.assertRaises(ValueError):c.build_identity(old,new)
    def test_upload_ui_rejected(self):
        with self.assertRaises(ValueError):
            c.validate_ui(self.r,"promotion-upload",dict(seconds=5,events=[dict(at=1,keys=["enter"])]))
    def test_ui_original_limits(self):
        for ui in (dict(seconds=91),dict(seconds=True),dict(seconds=5,touch=[[1,0.5,0.5,2,0]]),
                   dict(seconds=5,frames=[6]),dict(seconds=5,frames=[float("inf")])):
            with self.subTest(ui=ui),self.assertRaises(ValueError):c.validate_ui(self.r,"promotion-ui",ui)
    def test_ui_positive_uses_original_compiler(self):
        self.assertEqual(len(c.validate_ui(self.r,"promotion-ui",dict(seconds=5,events=[dict(at=1,keys=["enter"])]))),2)
    def test_result_rejection(self):
        for key,value in (("model_segment_accepted",False),("returncode",1),("forced_stop","cap")):
            result=copy.deepcopy(self.result);result[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                c.segment_receipts(result,self.plan,self.inv,self.build_ref,self.anchor_ref,self.anchor["source"]["roles"])
    def test_invocation_changed(self):
        for key in ("argv","environment","ordinary_promotion"):
            inv=copy.deepcopy(self.inv);inv[key]=[] if key=="argv" else {}
            with self.subTest(key=key),self.assertRaises(ValueError):
                c.segment_receipts(self.result,self.plan,inv,self.build_ref,self.anchor_ref,self.anchor["source"]["roles"])
    def test_exact_argv_injection_rejected(self):
        plan=copy.deepcopy(self.plan);plan["argv"]+=["--entry","0"]
        with self.assertRaises(ValueError):c.recovery_plan(self.r,plan,self.anchor_ref,self.anchor)
    def test_staging_requires_get(self):
        alias=self.r.read_json(self.anchor["source"]["alias_GET_ancestry"])
        alias["container_staging"]["GET_bytes_exact"]=False
        with self.assertRaises(ValueError):c.staged_anchor(self.r,alias,self.build)
    def test_frame_only_receipt_does_not_admit_parent(self):
        plan=copy.deepcopy(self.plan);plan["source_result"]=self.old["inputs"]["dialog_review"]
        with self.assertRaises((ValueError,KeyError)):
            c.recovery_plan(self.r,plan,self.anchor_ref,self.anchor)
    def test_managed_file_mismatch(self):
        rows=self.r.read_json(self.old["full_retry_inventory"]["after"]["inventory"])
        for row in rows:
            if row["path"]=="A:\\phoe-os.pnsc":row["sha256"]="0"*64
        with self.assertRaises(ValueError):c.persistent(rows,self.build)
    def test_probe_c_remains_rejected(self):
        rows=self.r.read_json(self.old["full_retry_inventory"]["after"]["inventory"])
        rows.append(dict(path="A:\\phoe-install-"+self.build["immutable_intent"]["sha256"][:20]+"\\probe-c",bytes=0,attr=0,sha256="0"*64))
        with self.assertRaises(ValueError):c.persistent(rows,self.build)

if __name__=="__main__":unittest.main(verbosity=2)

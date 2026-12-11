import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from host_evidence_resolver import EvidenceResolver
from host_installed_admission import model_transition, require_complete_admission, TRANSITION_REPORTS, OLD_MODEL

def pin(p):
    data=p.read_bytes()
    return dict(path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())

@unittest.skipUnless(os.environ.get("PHOE_RECOVERED_CATALOG"),"actual recovered evidence catalog required")
class ModelEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog=json.loads(Path(os.environ["PHOE_RECOVERED_CATALOG"]).read_text())
        def bysha(sha):
            return next(row["original"] for row in cls.catalog["entries"] if row["original"]["sha256"]==sha)
        cls.refs={k:bysha(v) for k,v in TRANSITION_REPORTS.items()}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"catalog";p.write_text(json.dumps(cls.catalog))
            r=EvidenceResolver(pin(p));b=r.read_json(cls.refs["build"]);c=r.read_json(cls.refs["comparison"])
        cls.binary=b["binary"]
        cls.alias=dict(cls.binary,path=c["new_build"]+"/headless-usb-pmu-pl022-v2/phoe-harness")
        cls.old=bysha(OLD_MODEL)
        cls.comparison=c
    def check(self,catalog=None,prior=None,alias=None,refs=None):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"catalog.json";p.write_text(json.dumps(catalog or self.catalog))
            r=EvidenceResolver(pin(p));v=refs or self.refs
            result=model_transition(r,v["build"],v["tests"],v["comparison"],prior or self.binary,alias or self.alias)
            result["read_set"]=r.finish()
            return result
    def test_actual_new_to_same_audit_model(self):
        result=self.check()
        self.assertFalse(result["ordinary_execution_admitted"])
        self.assertFalse(result["executable_role_equivalence"]["historical_symlink_restored"])
        self.assertEqual(result["source_files_checked"],161)
        self.assertEqual(len(result["read_set"]["inputs"]),178)
    def test_actual_old_to_new_audit_model(self):
        result=self.check(prior=self.old)
        self.assertEqual(result["model_from"],self.old)
    def test_wrong_comparison_role_path(self):
        with self.assertRaisesRegex(ValueError,"role mismatch"):
            self.check(alias=dict(self.alias,path="/unreviewed/model"))
    def test_wrong_prior_identity(self):
        with self.assertRaises(ValueError):
            self.check(prior=dict(self.binary,sha256="0"*64))
    def test_unreviewed_report_rejected(self):
        refs=copy.deepcopy(self.refs);refs["tests"]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"unreviewed transition"):
            self.check(refs=refs)
    def test_missing_old_code_is_not_implied_by_comparison_receipt(self):
        cat=copy.deepcopy(self.catalog)
        oldpath=self.comparison["old_build"]+"/"+self.comparison["unchanged_code_files"][0]["path"]
        cat["entries"]=[x for x in cat["entries"] if x["original"]["path"]!=oldpath]
        with self.assertRaisesRegex(ValueError,"missing or ambiguous"):
            self.check(catalog=cat)
    def test_missing_encoding_audit_is_not_implied_by_passed(self):
        cat=copy.deepcopy(self.catalog)
        testref=self.refs["tests"]
        row=next(x for x in cat["entries"] if x["original"]==testref)
        data=json.loads(Path(row["recovered"]["path"]).read_text())
        missing=data["cases"][0]["audit"]
        cat["entries"]=[x for x in cat["entries"] if x["original"]!=missing]
        with self.assertRaisesRegex(ValueError,"unresolved historical"):
            self.check(catalog=cat)
    def test_partial_model_check_never_admits_execution(self):
        with self.assertRaisesRegex(ValueError,"not admitted"):
            require_complete_admission()

if __name__=="__main__":unittest.main()

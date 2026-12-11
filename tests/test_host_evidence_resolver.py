import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from host_evidence_resolver import EvidenceResolver, SCHEMA, parse_json, identity

def pin(p):
    b=p.read_bytes()
    return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())

class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name).resolve()
        self.source=self.root/"source.json"
        self.source.write_bytes(b'{"path":"/old/evidence","qualified":false}\n')
        self.proof=self.root/"proof.json"
        self.proof.write_bytes(b'{"scope":"tiny host fixture, no guest"}\n')
        self.original=dict(pin(self.source),path="/old/immutable/source.json")
        self.record=dict(schema=SCHEMA,entries=[dict(original=self.original,
            recovered=pin(self.source),evidence=[pin(self.proof)])])
        self.catalog=self.root/"catalog.json"
    def tearDown(self):self.temp.cleanup()
    def resolver(self):
        self.catalog.write_text(json.dumps(self.record))
        return EvidenceResolver(pin(self.catalog))
    def test_original_dictionary_and_bytes_unchanged(self):
        r=self.resolver();before=self.source.read_bytes();p=dict(self.original)
        data=r.read_json(p)
        self.assertEqual(data["path"],"/old/evidence")
        self.assertEqual(p,self.original);self.assertEqual(before,self.source.read_bytes())
        self.assertFalse(r.finish()["historical_records_modified"])
    def test_missing_identity(self):
        r=self.resolver();wrong=dict(self.original,path="/old/other")
        with self.assertRaisesRegex(ValueError,"unresolved"):r.read_json(wrong)
    def test_same_path_different_sha_not_substituted(self):
        r=self.resolver();wrong=dict(self.original,sha256="0"*64)
        with self.assertRaisesRegex(ValueError,"unresolved"):r.read_json(wrong)
    def test_size_bool_rejected(self):
        with self.assertRaises(ValueError):identity(dict(self.original,bytes=False))
    def test_duplicate_catalog_entry_rejected(self):
        self.record["entries"]*=2
        with self.assertRaises(ValueError):self.resolver()
    def test_content_substitution_rejected(self):
        self.record["entries"][0]["recovered"]["sha256"]="0"*64
        with self.assertRaises(ValueError):self.resolver()
    def test_missing_proof_rejected(self):
        self.record["entries"][0]["evidence"]=[]
        with self.assertRaises(ValueError):self.resolver()
    def test_symlink_input_rejected(self):
        link=self.root/"alias";link.symlink_to(self.source)
        self.record["entries"][0]["recovered"]["path"]=str(link)
        r=self.resolver()
        with self.assertRaises(ValueError):r.read_json(self.original)
    def test_data_changed_after_read(self):
        r=self.resolver();r.read_json(self.original)
        self.source.write_bytes(b'{"path":"/old/evidence","qualified":true}\n')
        with self.assertRaises(ValueError):r.finish()
    def test_proof_changed_after_read(self):
        r=self.resolver();r.read_json(self.original);self.proof.write_bytes(b"changed")
        with self.assertRaises(ValueError):r.finish()
    def test_catalog_changed_after_read(self):
        r=self.resolver();r.read_json(self.original);self.catalog.write_text("{}")
        with self.assertRaises(ValueError):r.finish()
    def test_ambiguous_unpinned_sibling_rejected(self):
        p=self.root/"other";p.write_bytes(b"other")
        self.record["entries"].append(dict(original=dict(pin(p),path=self.original["path"]),
          recovered=pin(p),evidence=[pin(self.proof)]))
        r=self.resolver()
        with self.assertRaises(ValueError):r.original_for_path(self.original["path"])
    def test_parent_traversal_rejected(self):
        with self.assertRaises(ValueError):identity(dict(self.original,path="/old/../escape"))
    def test_read_limit(self):
        r=self.resolver()
        with self.assertRaises(ValueError):r.read_bytes(self.original,1)
    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):parse_json(b'{"x":1,"x":2}')
    def test_nonfinite_json(self):
        with self.assertRaises(ValueError):parse_json(b'{"x":NaN}')

    def test_positive_exponent_overflow(self):
        with self.assertRaisesRegex(ValueError,"nonfinite JSON number"):
            parse_json(b'{"x":1e999}')
    def test_negative_value_exponent_overflow(self):
        with self.assertRaisesRegex(ValueError,"nonfinite JSON number"):
            parse_json(b'{"x":-1e999}')
    def test_finite_float_and_negative_exponent(self):
        self.assertEqual(parse_json(b'{"x":1.25e2,"y":-2.5e-3}'),{"x":125.0,"y":-0.0025})

if __name__=="__main__":unittest.main()

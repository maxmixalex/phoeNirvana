#!/usr/bin/env python3
"""Host controls for original storage predicates. No model is executed."""
import gzip
import hashlib
import json
import struct
import unittest
from pathlib import Path
from unittest.mock import patch
from host_evidence_resolver import EvidenceResolver, exact
import host_installation_storage as s

ROOT=Path("/tmp/phoe-si34-host-admission-evidence-20261209-r1")
CATALOG=ROOT/"CATALOG-r5.json"
def pin(p):
    b=p.read_bytes()
    return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def resolver():
    return EvidenceResolver(pin(CATALOG))
def spec(sha):
    return next(x["original"] for x in json.loads(CATALOG.read_bytes())["entries"]
                if x["original"]["sha256"]==sha)
def encoded(indices):
    return b"PNDELTA1"+struct.pack("<4I",2112,65536,6,len(indices))+b"".join(
        struct.pack("<I",i)+bytes([i%251])*s.BLOCK_BYTES for i in indices)
def events():
    return [dict(kind="mutation-intent",row=5,seq=1),
            dict(kind="mutation-committed",row=5,seq=2),
            dict(kind="audit-coverage",complete=True,overflow=False),
            dict(kind="delta-export-complete")]

class StorageTests(unittest.TestCase):
    def test_exact_delta(self):
        self.assertEqual(list(s.delta_blocks(encoded([0,3,1023]),3)),[0,3,1023])
    def test_geometry(self):
        b=bytearray(encoded([0]));struct.pack_into("<I",b,8,2048)
        with self.assertRaises(ValueError):s.delta_blocks(bytes(b))
    def test_delta_eof(self):
        for b in (encoded([0])[:-1],encoded([0])+b"x"):
            with self.subTest(n=len(b)),self.assertRaises(ValueError):s.delta_blocks(b)
    def test_delta_order(self):
        for ids in ([3,3],[3,2],[1024]):
            with self.subTest(ids=ids),self.assertRaises(ValueError):s.delta_blocks(encoded(ids))
    def test_delta_receipt_count(self):
        with self.assertRaises(ValueError):s.delta_blocks(encoded([0]),2)
    def test_commit_positive(self):
        self.assertEqual(len(s.committed_events(events(),1,True)),1)
    def test_commit_missing_intent(self):
        with self.assertRaises(ValueError):s.committed_events(events()[1:],1,True)
    def test_commit_bad_row_or_sequence(self):
        for key,value in (("row",6),("seq",3)):
            rows=events();rows[1][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):s.committed_events(rows,1,True)
    def test_commit_pending_or_overlap(self):
        for rows in ([events()[0],events()[2],events()[3]],[events()[0]]+events()):
            with self.subTest(rows=rows),self.assertRaises(ValueError):s.committed_events(rows,1,True)
    def test_coverage_and_export(self):
        for rows in (events()[:2]+events()[3:],events()[:-1],events()+[events()[-1]]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):s.committed_events(rows,1,True)
    def test_actual_storage_and_stock(self):
        r=resolver()
        a=r.read_json(spec("13dfd9ddbfacc85f6ad766a769a4f8fc08cc0f188359cf613e516c371c41e1a5"))
        c=r.read_json(spec("45c8e8e928255085ce8ebf169ece0db6ddebb5f42e3bfd2073d616796419e43d"))
        s.reconstructed(r,a["source"]["reconstruction"])
        cold=r.read_json(a["cold_result"]);p=r.read_json(cold["plan"])
        self.assertEqual(s.cold_storage(r,cold,p,a["source"])["exported_blocks"],cold["materialized_media"]["completed_exported_blocks"])
        build=r.read_json(c["inputs"]["launcher"])
        self.assertTrue(exact(s.stock_endpoint(r,cold,build,True),a["stock_observation"]))
        inventories=[]
        for key,which in (("before_inventory","before"),("after_inventory","after")):
            q=c["inputs"][key];obj=r.read_json(q)
            model=next(x for x in obj["source_pins"] if x["sha256"]==s.NATIVE_MODEL)
            rows,receipt=s.native_inventory(r,q,c["full_retry_inventory"][which]["exact_media"],model)
            self.assertTrue(exact(receipt,c["full_retry_inventory"][which]));inventories.append(rows)
        self.assertTrue(exact(*inventories))
        final=r.read_json(c["inputs"]["final_result"])
        self.assertTrue(exact(s.stock_endpoint(r,final,build),c["stock_endpoint"]))
        self.assertFalse(r.finish()["model_executed"])
    def test_native_ram_requires_finished_row(self):
        r=resolver();c=r.read_json(spec("45c8e8e928255085ce8ebf169ece0db6ddebb5f42e3bfd2073d616796419e43d"))
        q=c["inputs"]["before_inventory"];obj=r.read_json(q)
        model=next(x for x in obj["source_pins"] if x["sha256"]==s.NATIVE_MODEL)
        original=r.read_bytes
        def altered(p,limit=1<<30):
            b=original(p,limit)
            if p["path"].endswith("/inventory.ram.bin"):
                b=bytearray(b);struct.pack_into("<I",b,32+300,1);return bytes(b)
            return b
        # Parser negative only: no real file or catalog is mutated.
        with patch.object(r,"read_bytes",side_effect=altered),self.assertRaises(ValueError):
            s.native_inventory(r,q,c["full_retry_inventory"]["before"]["exact_media"],model)
    def test_stock_code_receipt_mismatch(self):
        r=resolver();c=r.read_json(spec("45c8e8e928255085ce8ebf169ece0db6ddebb5f42e3bfd2073d616796419e43d"))
        build=r.read_json(c["inputs"]["launcher"]);build["original_function_identity"][0]["sha256"]="0"*64
        final=r.read_json(c["inputs"]["final_result"])
        with self.assertRaises(ValueError):s.stock_endpoint(r,final,build)

if __name__=="__main__":unittest.main(verbosity=2)

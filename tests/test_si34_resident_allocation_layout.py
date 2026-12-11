"""Allocator admission rejects a forged compact size or unpaired code layout."""
import copy
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from si34_resident_state import allocation_layout_from_elf, check_compact_runtime_allocation

class Segment(dict):
    def data(self): return self.raw

class Symbols:
    def __init__(self, values): self.values=values
    def get_symbol_by_name(self, name): return self.values.get(name)

class Elf:
    def __init__(self, compact=True):
        size=(764 if compact else 768)*1024
        self.symbols={name:[dict(st_value=address,st_size=length,st_info={'type':'STT_OBJECT'})]
                      for name,address,length in [('heap',0x11003d90,size),('locks',0x11003788,1536),
                                                   ('pnr_nest_commit_protocol',0x11e00040,4)]}
        self.code=Segment(p_type='PT_LOAD',p_flags=5,p_vaddr=0x11e00000,
                          p_memsz=38912 if compact else 36736,p_filesz=38912 if compact else 36736)
        self.code.raw=bytearray(self.code['p_filesz']);struct.pack_into('<I',self.code.raw,64,3 if compact else 2)
        self.private=Segment(p_type='PT_LOAD',p_flags=6,p_vaddr=0x11000000,
                             p_memsz=806440 if compact else 810536,p_filesz=0)
    def get_section_by_name(self, name): return Symbols(self.symbols) if name=='.symtab' else None
    def iter_segments(self): return iter([self.code,self.private])

class AllocationAdmission(unittest.TestCase):
    def test_legacy_and_compact_are_distinct(self):
        self.assertEqual(allocation_layout_from_elf(Elf(False))['heap']['bytes'],786432)
        self.assertEqual(allocation_layout_from_elf(Elf())['heap']['bytes'],782336)
    def test_unknown_sizes(self):
        for size in (0,782320,782337,786448):
            with self.subTest(size=size):
                e=Elf();e.symbols['heap'][0]['st_size']=size
                with self.assertRaises(ValueError):allocation_layout_from_elf(e)
    def test_object_integrity_and_overlap(self):
        changes=[('heap','st_value',0x11003d91),('heap','st_value',0x110fb000),
                 ('locks','st_value',0x11003d90),('locks','st_size',1535)]
        for name,key,value in changes:
            with self.subTest(change=(name,key,value)):
                e=Elf();e.symbols[name][0][key]=value
                with self.assertRaises(ValueError):allocation_layout_from_elf(e)
        e=Elf();e.symbols['heap'].append(copy.deepcopy(e.symbols['heap'][0]))
        with self.assertRaises(ValueError):allocation_layout_from_elf(e)
    def test_compact_requires_exact_page_exchange(self):
        for segment in ('code','private'):
            with self.subTest(segment=segment):
                e=Elf();getattr(e,segment)['p_memsz']+=4096
                with self.assertRaises(ValueError):allocation_layout_from_elf(e)
        e=Elf();e.private['p_flags']=7
        with self.assertRaises(ValueError):allocation_layout_from_elf(e)
    def test_compact_requires_native_protocol_marker(self):
        for protocol in (0,1,2,4):
            with self.subTest(protocol=protocol):
                e=Elf();struct.pack_into('<I',e.code.raw,64,protocol)
                with self.assertRaises(ValueError):allocation_layout_from_elf(e)
        for key,value in [('st_size',8),('st_value',0x11e10000)]:
            e=Elf();e.symbols['pnr_nest_commit_protocol'][0][key]=value
            with self.assertRaises(ValueError):allocation_layout_from_elf(e)
    def test_new_runtime_cannot_grow_total_reservation(self):
        for resident,capsule in [(1856,388*4096),(1852,389*4096),(2048,388*4096)]:
            with self.subTest(layout=(resident,capsule)):
                with self.assertRaises(ValueError):
                    check_compact_runtime_allocation(dict(resident_reservation_kib=resident,capsule_bytes=capsule))
    def test_compact_runtime_must_have_original_pinned_input(self):
        runtime=dict(resident_reservation_kib=1852,capsule_bytes=388*4096)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'capsule.json';p.write_text('{}')
            runtime['capsule']=dict(path=str(p),bytes=2,sha256='0'*64)
            with self.assertRaises(ValueError):check_compact_runtime_allocation(runtime)

if __name__=='__main__':unittest.main()

"""Synthetic ARM branch identities; no original firmware bytes required."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import nest_rel31_observer_patch as module

class ObserverDerivation(unittest.TestCase):
    def setUp(self):
        self.original=bytearray(0x100)
        self.sites=((module.BASE+0x20,module.BASE+0x80,'first'),
                    (module.BASE+0x40,module.BASE+0x90,'next'))
        for site,target,_ in self.sites:
            struct.pack_into('<I',self.original,site-module.BASE,
                0xeb000000|(((target-site-8)//4)&0xffffff))
        self.symbols={'first':0x11e01000,'next':0x11e02000}
        self.patches=[patch.object(module,'SITES',self.sites),
                      patch.object(module,'RAW_SHA',hashlib.sha256(self.original).hexdigest())]
        for p in self.patches:p.start();self.addCleanup(p.stop)

    def test_only_two_guarded_words_change(self):
        rows=module.observer_patches(bytes(self.original),self.symbols)
        derived=bytearray(self.original);module.apply_observers(derived,rows)
        for row in rows:
            site=row['address'];word=struct.unpack_from('<I',derived,site-module.BASE)[0]
            offset=word&0xffffff
            if offset&0x800000:offset-=1<<24
            self.assertEqual(site+8+offset*4,row['target_address'])
        allowed={site-module.BASE+i for site,_,_ in self.sites for i in range(4)}
        self.assertTrue(all(a==b or i in allowed for i,(a,b)in enumerate(zip(self.original,derived))))
        with self.assertRaises(ValueError):module.apply_observers(derived,rows)

    def test_raw_digest_and_actual_branch_guard(self):
        changed=bytearray(self.original);changed[0]^=1
        with self.assertRaises(ValueError):module.observer_patches(changed,self.symbols)
        for value in (0xea000000,0x1b000000,0xeb000000):
            changed=bytearray(self.original);struct.pack_into('<I',changed,0x20,value)
            with patch.object(module,'RAW_SHA',hashlib.sha256(changed).hexdigest()):
                with self.assertRaises(ValueError):module.observer_patches(changed,self.symbols)

    def test_target_missing_alignment_and_private_range(self):
        for value in (None,True,0x11e01001,0x11f00000,0x10000000):
            with self.assertRaises(ValueError):
                module.observer_patches(self.original,{'first':value,'next':0x11e02000})

if __name__=='__main__':unittest.main()

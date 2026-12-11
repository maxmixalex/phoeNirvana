"""Actual borrowed-frame mapping helpers with explicit host table fixtures.

This does not emulate the UI or qualify cache/display hardware behavior.
"""
import ctypes
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AnimationMemory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        source = Path(cls.temp.name) / 'mapping.c'
        source.write_text(r'''
#include <stdint.h>
#define PN_RAM_BASE 0x10000000u
static int pn_range(uint32_t a,uint32_t n,uint32_t b,uint32_t z) {
    return a>=b && n<=z && a-b<=z-n;
}
static int table_memory(uint32_t a,uint32_t n,uint32_t ram) {
    return pn_range(a,n,PN_RAM_BASE,ram) || pn_range(a,n,0xa4000000u,0x20000u);
}
static int overlaps(uint32_t a,uint32_t n,uint32_t b,uint32_t z) {
    return a<b ? b-a<n : a-b<z;
}
static uint32_t table_words[8192];
static uint32_t read_word(uint32_t a) {
    if(a>=0x10afc000u && a<0x10b04000u) return table_words[(a-0x10afc000u)/4];
    if(a>=0x10b0ac00u && a<0x10b0b400u) return table_words[6144+(a-0x10b0ac00u)/4];
    return 0;
}
#define PNLA_MEMORY_WORD(a) read_word(a)
#include "boot_animation_memory.inc"
static struct anm_map map;
void set_word(uint32_t a,uint32_t v) {
    if(a>=0x10afc000u && a<0x10b04000u) table_words[(a-0x10afc000u)/4]=v;
    else if(a>=0x10b0ac00u && a<0x10b0b400u) table_words[6144+(a-0x10b0ac00u)/4]=v;
}
void reset(void) {
    for(unsigned i=0;i<8192;i++)table_words[i]=0;
    map=(struct anm_map){0x2000000u,0x10afc000u,1u,1u};
    for(uint32_t a=0x10000000u;a<0x12000000u;a+=0x100000u)
        set_word(map.ttbr+4*(a>>20),a|0xc1eu);
    set_word(map.ttbr+4*0x11fu,0x10b0ac11u);
    set_word(map.ttbr+4*0x180u,0x10b0b011u);
    for(uint32_t i=0;i<256;i++) {
        set_word(0x10b0ac00u+4*i,(0x11f00000u+(i/16)*65536u)|0xff1u);
        set_word(0x10b0b000u+4*i,(0x11ec0000u+(i/16)*65536u)|0xffdu);
    }
}
int identity(uint32_t a,uint32_t n) {return anm_init(&map)&&anm_identity(&map,a,n);}
int away(uint32_t a,uint32_t n,uint32_t f,uint32_t b,uint32_t z) {
    return anm_init(&map)&&anm_away(&map,a,n,f,b,z);
}
int tables(uint32_t f,uint32_t b,uint32_t z) {
    return anm_init(&map)&&anm_tables_away(&map,f,b,z);
}
void domains(uint32_t v) {map.domains=v;}
void mmu(uint32_t v) {map.mmu=v;}
''')
        library = Path(cls.temp.name) / 'mapping.so'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all', '-shared', '-fPIC',
                        '-I'+str(ROOT/'src/launcher_v2'), str(source), '-o', str(library)], check=True)
        cls.lib = ctypes.CDLL(str(library))
        for name, count in [('set_word', 2), ('identity', 2), ('away', 5), ('tables', 3),
                            ('domains', 1), ('mmu', 1)]:
            getattr(cls.lib, name).argtypes = [ctypes.c_uint32]*count

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.lib.reset()

    def test_observed_large_framebuffer_and_section_backup(self):
        self.assertEqual(self.lib.identity(0x11fda800, 153600), 1)
        self.assertEqual(self.lib.identity(0x11b00000, 153600), 1)
        self.assertEqual(self.lib.tables(0x11fda800, 0x11b00000, 153600), 1)
        self.assertEqual(self.lib.away(0x1800d400, 2048, 0x11fda800, 0x11b00000, 153600), 1)

    def test_actual_stack_alias_cannot_overlap_either_write_target(self):
        for frame, backup in [(0x11ecd400, 0x11b00000), (0x11fda800, 0x11ecd400)]:
            self.assertEqual(self.lib.away(0x1800d400, 2048, frame, backup, 153600), 0)

    def test_large_page_checks_each_descriptor_and_each_ap_quarter(self):
        # Actual framebuffer first entry is 0x11fd0ff1. Next 4KiB descriptor
        # must also be valid; a large page cannot hide inconsistent entries.
        self.lib.set_word(0x10b0ac00+4*0xdb, 0x11fc0ff1)
        self.assertEqual(self.lib.identity(0x11fda800, 153600), 0)
        self.lib.reset()
        self.lib.set_word(0x10b0ac00+4*0xda, 0x11fd0cf1)  # AP quarter2=0
        self.assertEqual(self.lib.identity(0x11fda800, 1024), 0)
        self.lib.domains(3)
        self.assertEqual(self.lib.identity(0x11fda800, 1024), 1)

    def test_small_pages_check_all_four_ap_fields(self):
        self.lib.set_word(0x10b0ac00+4*0xda, 0x11fdaff2)
        self.assertEqual(self.lib.identity(0x11fda800, 2048), 1)
        self.lib.set_word(0x10b0ac00+4*0xda, 0x11fda3f2)  # fourth AP=0
        self.assertEqual(self.lib.identity(0x11fda800, 2048), 0)

    def test_unknown_tables_pages_and_domains_fail_closed(self):
        for descriptor in [0, 0x11fdaff3]:
            self.lib.set_word(0x10b0ac00+4*0xda, descriptor)
            self.assertEqual(self.lib.identity(0x11fda800, 1024), 0)
        self.lib.reset()
        self.lib.set_word(0x10afc000+4*0x11f, 0x10b0a013)
        self.assertEqual(self.lib.identity(0x11fda800, 1024), 0)
        self.lib.reset()
        for domain in [0, 2]:
            self.lib.domains(domain)
            self.assertEqual(self.lib.identity(0x11fda800, 1024), 0)

    def test_l1_coarse_and_fine_tables_cannot_be_written(self):
        for target in [0x10afc000, 0x10b0ac00, 0x10b0b000]:
            self.assertEqual(self.lib.tables(target, 0x11b00000, 153600), 0)
            self.assertEqual(self.lib.tables(0x11fda800, target, 153600), 0)
        self.lib.set_word(0x10afc000+4*0x190, 0x11b00003)
        self.assertEqual(self.lib.tables(0x11fda800, 0x11b00000, 153600), 0)

    def test_range_overflow_fault_and_flat_mapping(self):
        for address, size in [(0x11fda800, 0), (0xfffffff0, 32), (0x12000000, 4),
                              (0x11fda800, 153604)]:
            self.assertEqual(self.lib.identity(address, size), 0)
        self.lib.mmu(0)
        self.assertEqual(self.lib.identity(0x11fda800, 153600), 1)
        self.assertEqual(self.lib.away(0x1800d400, 2048, 0x11fda800, 0x11b00000, 153600), 0)


if __name__ == '__main__':
    unittest.main()

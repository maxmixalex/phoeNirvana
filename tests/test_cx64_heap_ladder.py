"""Host malloc/free failure paths in the exact ordinary-probe core, no guest."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "r914_heap_ladder.h"
static _Alignas(8) unsigned char storage[524288+24];
static unsigned fail_at, calls, frees, live, peak, shift;
static uint32_t actual_bytes;
void *pn_malloc(uint32_t n) {
    assert(!live); assert(n <= 524288); ++calls;
    if (calls == fail_at) return NULL;
    storage[shift+7] = 0xa9; storage[shift+8+n] = 0x6c;
    actual_bytes = n; live = 1; if (peak < n) peak = n;
    return storage+8+shift;
}
void pn_free(void *p) {
    assert(live == 1); assert(p == storage+8+shift);
    assert(storage[shift+7] == 0xa9); assert(storage[shift+8+actual_bytes] == 0x6c);
    live = 0; ++frees;
}
int main(int argc, char **argv) {
    assert(argc == 4); unsigned limit = (unsigned)strtoul(argv[1], NULL, 0);
    fail_at = (unsigned)strtoul(argv[2], NULL, 0); shift = (unsigned)strtoul(argv[3], NULL, 0);
    assert(shift <= 4); struct pn_heap_result r;
    int status = pn_heap_ladder(limit, &r);
    assert(!live && !r.live && calls == r.attempted);
    printf("{\"status\":%d,\"calls\":%u,\"frees\":%u,\"peak\":%u,"
           "\"completed\":%u,\"null_bytes\":%u,\"a4\":%u,\"invalid_alignment\":%u}\n",
           status,calls,frees,peak,r.completed,r.null_bytes,r.alignment4_only,r.invalid_alignment);
    return 0;
}
'''


class LadderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        p = Path(cls.tmp.name); (p/'harness.c').write_text(HARNESS)
        cls.exe = p/'test'
        subprocess.run([shutil.which('cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=undefined', '-fno-sanitize-recover=all',
            '-I'+str(ROOT/'src/app_probe'), str(p/'harness.c'),
            str(ROOT/'src/app_probe/r914_heap_ladder.c'), '-o', str(cls.exe)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_case(self, limit=65536, fail=0, shift=0):
        return json.loads(subprocess.check_output([str(self.exe), str(limit), str(fail), str(shift)]))

    def test_small_all_complete(self):
        d = self.run_case(); self.assertEqual((d['status'],d['calls'],d['frees'],d['peak']), (0,8,8,65536))

    def test_each_NULL_stops_without_later_request_or_leak(self):
        sizes = [1,7,8,31,1024,4096,16384,65536]
        for i,n in enumerate(sizes,1):
            with self.subTest(i=i):
                d = self.run_case(fail=i)
                self.assertEqual((d['status'],d['calls'],d['frees'],d['null_bytes']), (1,i,i-1,n))

    def test_four_aligned_is_observation_not_modern_SDK_failure(self):
        d = self.run_case(shift=4)
        self.assertEqual((d['status'],d['a4'],d['completed']), (0,8,8))

    def test_invalid_alignment_releases_exact_owned_pointer_once(self):
        d = self.run_case(shift=1)
        self.assertEqual((d['status'],d['calls'],d['frees'],d['invalid_alignment']), (4,1,1,1))

    def test_invalid_tier_makes_no_allocator_call(self):
        for limit in (0,1,65535,65537,1048576):
            with self.subTest(limit=limit):
                d = self.run_case(limit)
                self.assertEqual((d['status'],d['calls'],d['frees']), (3,0,0))

    def test_larger_tiers_bounded_only_host_core(self):
        for limit,count in ((131072,9),(262144,10),(524288,11)):
            with self.subTest(limit=limit):
                d = self.run_case(limit)
                self.assertEqual((d['status'],d['calls'],d['frees'],d['peak']), (0,count,count,limit))


if __name__ == '__main__':
    unittest.main()

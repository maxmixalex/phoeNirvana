"""Small host-only tests of the actual passive include; no model/guest run."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STUB = r'''
#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
static unsigned char ram[0x90000], saved[sizeof ram];
static FILE *trace_file = stdout;
static int mapping_failure;
static uint32_t mmu_translate(uint32_t a, bool writing, void *fault, uint8_t *s) {
    if (writing || fault) std::abort();
    if (mapping_failure == 1) *s = 5;
    if (mapping_failure == 2) return 0x13000000;
    return a;
}
static void *phys_mem_ptr(uint32_t a, uint32_t n) {
    if (a < 0x11400000 || a >= 0x11490000 || n > 0x11490000-a) return nullptr;
    return ram+a-0x11400000;
}
#include "HEAP_INCLUDE"
static void put(uint32_t a, uint32_t v) { memcpy(phys_mem_ptr(a, 4), &v, 4); }
static uint32_t node(unsigned i) { return 0x11410000+i*128; }
static void initialize() {
    put(0x11486a5c, 7);put(0x11486a68, node(0));
    for (unsigned i=0;i<7;++i) {
        put(node(i),node((i+6)%7));put(node(i)+4,node((i+1)%7));
        put(node(i)+20,0x44594e41);memcpy(phys_mem_ptr(node(i)+24,8),"SYSMEM",7);
        put(node(i)+32,0x115ec000);put(node(i)+36,4096);put(node(i)+44,100+i);
    }
}
static void observe(uint64_t t) {
    memcpy(saved,ram,sizeof ram);pnsi_observe_heap(t);
    if (memcmp(saved,ram,sizeof ram)) std::abort();
}
int main(int argc,char **argv) {
    if (argc!=2) return 2;
    initialize();observe(0);
    const char *test=argv[1];
    if (!strcmp(test,"normal")) {
        put(node(0)+44,1);observe(999999999); // throttled sample must not lower minimum
        put(node(0)+44,50);observe(1000000000);
        put(node(0)+44,90);observe(2000000000);return 0;
    }
    if (!strcmp(test,"identity")) {
        memcpy(phys_mem_ptr(node(0)+24,8),"FSMEM\0\0",8);
        put(node(0)+44,200);observe(1000000000);return 0;
    }
    if (!strcmp(test,"clock")) { observe(2000000000);observe(1000000000);observe(4000000000);return 0; }
    if (!strcmp(test,"map")) mapping_failure=1;
    else if (!strcmp(test,"physical")) mapping_failure=2;
    else if (!strcmp(test,"count")) put(0x11486a5c,17);
    else if (!strcmp(test,"empty")) put(0x11486a5c,0);
    else if (!strcmp(test,"magic")) put(node(1)+20,0);
    else if (!strcmp(test,"cycle")) put(node(1)+4,node(0));
    else if (!strcmp(test,"reverse")) put(node(1),node(5));
    else if (!strcmp(test,"available")) put(node(1)+44,4097);
    else if (!strcmp(test,"extent")) put(node(1)+36,0xffffffff);
    else return 3;
    observe(1000000000);
    initialize();mapping_failure=0;observe(2000000000);
}
'''


class PassiveHeap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("g++")
        if not compiler:
            raise unittest.SkipTest("g++ unavailable")
        cls.tmp = tempfile.TemporaryDirectory(prefix="si2-heap-", dir="/tmp")
        source = Path(cls.tmp.name)/"test.cpp"
        source.write_text(STUB.replace("HEAP_INCLUDE", str(ROOT/"models/profiles/si2-native-disk/heap_observe.inc")))
        cls.binary = source.with_suffix("")
        subprocess.run([compiler, "-std=c++11", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(source), "-o", str(cls.binary)], check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_case(self, name):
        result = subprocess.run([self.binary, name], check=True, capture_output=True, text=True, timeout=3)
        return [json.loads(x) for x in result.stdout.splitlines()]

    def test_throttled_minimum_readonly_and_no_pool_total(self):
        records = self.run_case("normal")
        self.assertEqual([r["guest_ns"] for r in records], [0, 1000000000, 2000000000])
        self.assertEqual([r["pools"][0]["sampled_minimum_available"] for r in records], [100, 50, 50])
        self.assertTrue(all(r["count"] == 7 and not r["pool_totals_additive"] and not r["true_heap_peak"] for r in records))
        self.assertEqual(records[-1]["pools"][0]["valid_samples"], 3)

    def test_invalid_samples_do_not_change_minimum_or_guest_memory(self):
        for case in ("map", "physical", "count", "empty", "magic", "cycle", "reverse", "available", "extent"):
            with self.subTest(case=case):
                records = self.run_case(case)
                self.assertEqual([r["valid"] for r in records], [True, False, True])
                self.assertEqual(records[-1]["pools"][0]["valid_samples"], 2)
                self.assertEqual(records[-1]["pools"][0]["sampled_minimum_available"], 100)

    def test_pool_identity_change_starts_a_new_minimum(self):
        p = self.run_case("identity")[-1]["pools"][0]
        self.assertEqual((p["name"], p["sampled_minimum_available"], p["valid_samples"], p["identity_first_guest_ns"]),
                         ("FSMEM", 200, 1, 1000000000))

    def test_clock_regression_stops_only_observation(self):
        r = self.run_case("clock")
        self.assertEqual([x["valid"] for x in r], [True, True, False])
        self.assertEqual(r[-1]["reason"], "guest-time-regressed")


if __name__ == "__main__":
    unittest.main()

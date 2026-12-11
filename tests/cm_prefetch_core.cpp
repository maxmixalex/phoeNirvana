/* Actual modified cpu.cpp + thumb_interpreter.cpp, actual frontend guard.
 * Synthetic host fixtures only: no firmware, device model or NAND. The
 * post-fetch callback stops allowed controls before instruction execution. */
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cinttypes>
#include <cstring>
#include <sys/mman.h>
#include "emu.h"
#include "cpu.h"
#include "cpudefs.h"
#include "mem.h"
#include "mmu.h"
#include "asmcode.h"
#include "debug.h"
#include "prefetch_guard.h"

bool exiting;
int cycle_count_delta;
uint32_t cpu_events;
ac_entry *addr_cache;
static FILE *trace_file;
static uint64_t steps=17;
static const char *stop_reason="test";
#include "prefetch_frontend.inc"

static unsigned fetched,postfetch,interpreted,exceptions,device_accesses,cache_flushes,cases;
static uint8_t *storage;
static ac_entry *cache;
extern "C" void *addr_cache_miss(uint32_t,bool,fault_proc*) { ++fetched;return storage; }
extern "C" void addr_cache_flush(void) { ++cache_flushes; }
extern "C" bool pn_before_instruction(uint32_t,uint32_t,uint32_t) { ++postfetch;exiting=true;return false; }
extern "C" void pn_cpu_exception(int) { ++exceptions; }
extern "C" bool pn_stop_cpu_exception(int) { return false; }
extern "C" void armloader_cb(void) { assert(false); }
void do_arm_instruction(Instruction) { ++interpreted;assert(false); }
extern "C" void debugger(enum DBG_REASON,uint32_t) { assert(false); }
extern "C" void gui_debug_printf(const char*,...) { assert(false); }
extern "C" void warn(const char*,...) { assert(false); }
extern "C" void error(const char*,...) { abort(); }
extern "C" void return_to_loop(void) { abort(); }
extern "C" uint32_t read_byte(uint32_t) { ++device_accesses;abort(); }
extern "C" uint32_t read_half(uint32_t) { ++device_accesses;abort(); }
extern "C" uint32_t read_word(uint32_t) { ++device_accesses;abort(); }
extern "C" void write_byte(uint32_t,uint32_t) { ++device_accesses;abort(); }
extern "C" void write_half(uint32_t,uint32_t) { ++device_accesses;abort(); }
extern "C" void write_word(uint32_t,uint32_t) { ++device_accesses;abort(); }

static void reset(uint32_t pc,bool thumb) {
    memset(&arm,0,sizeof arm);
    for (unsigned i=0;i<16;++i)arm.reg[i]=0x12340000+i;
    arm.reg[15]=pc;arm.cpsr_low28=MODE_SVC|0xc0|(thumb?0x20:0);
    arm.cpsr_n=1;arm.cpsr_c=1;arm.control=0x13579;arm.translation_table_base=0x2468000;
    fetched=postfetch=interpreted=device_accesses=exceptions=cache_flushes=0;
    exiting=false;cycle_count_delta=-9;cpu_events=0x10;
    pn_fetch_checks=0;pn_fetch_stopped=false;stop_reason="test";steps=17;
    addr_cache=nullptr; /* Any premature instruction translation/fetch faults. */
}

static void run_loop() { if(current_instr_size==2)cpu_thumb_loop();else cpu_arm_loop(); }

static void blocked(uint32_t pc,bool thumb) {
    reset(pc,thumb);
    const arm_state before=arm;const uint32_t events=cpu_events;const int cycles=cycle_count_delta;
    run_loop();
    assert(exiting && pn_fetch_stopped && pn_fetch_checks==1);
    assert(memcmp(&before,&arm,sizeof arm)==0 && cpu_events==events && cycle_count_delta==cycles);
    assert(fetched==0 && postfetch==0 && interpreted==0 && device_accesses==0 && exceptions==0 && cache_flushes==0);
    assert(pn_fetch_stop_pc==pc && pn_fetch_stop_width==(thumb?2u:4u));
    assert(pn_fetch_stop_address==(pc&~(thumb?1u:3u)) && pn_fetch_stop_cpsr==get_cpsr());
    assert(pn_fetch_stop_step==17 && !strcmp(stop_reason,"observer-prefetch-range"));++cases;
}

static void allowed(uint32_t pc,bool thumb,bool enabled=true) {
    reset(pc,thumb);cpu_events=0;
    const uint32_t aligned=pc&~(thumb?1u:3u);
    const size_t index=(uint64_t(aligned)>>10)*2;
    cache[index]=reinterpret_cast<ac_entry>(3);addr_cache=cache;
    *reinterpret_cast<uint32_t*>(storage)=thumb?0x46c046c0u:0xe1a00000u;
    RAM_FLAGS(storage)=0;
    run_loop();
    assert(fetched==1 && postfetch==1 && interpreted==0 && device_accesses==0);
    assert(!pn_fetch_stopped && pn_fetch_checks==(enabled?1u:0u));
    assert(cycle_count_delta==-9 && steps==17 && cpu_events==0);
    assert(arm.reg[15]==(thumb?pc:aligned));
    cache[index]=nullptr;++cases;
}

int main(int argc,char **argv) {
    assert(argc==2 || argc==3);trace_file=fopen(argv[1],"wb");assert(trace_file);
    cache=static_cast<ac_entry*>(mmap(nullptr,AC_NUM_ENTRIES*sizeof(ac_entry),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    storage=static_cast<uint8_t*>(mmap(nullptr,MEM_MAXSIZE+4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    assert(cache!=MAP_FAILED && storage!=MAP_FAILED);
    if (argc==3) {
        assert(!strcmp(argv[2],"blocked-only") || !strcmp(argv[2],"blocked-arm") || !strcmp(argv[2],"blocked-thumb"));
        assert(pn_fetch_add(&pn_fetch_policy,"0","0x80000"));
        if (strcmp(argv[2],"blocked-thumb")) blocked(0x10000001,false);
        if (strcmp(argv[2],"blocked-arm")) blocked(0x10000001,true);
        fclose(trace_file);return 0;
    }
    static_assert(sizeof(arm_state)==204,"CPU snapshot ABI changed");
    uint64_t n=0;
    for (const char *bad : {"","-1","+1"," 1","0x","0x100000001","4294967297","1z"}) {
        assert(!pn_fetch_number(bad,&n));++cases;
    }
    assert(pn_fetch_number("0x100000000",&n)&&n==UINT64_C(0x100000000));++cases;
    PnFetchPolicy invalid={};
    assert(!pn_fetch_add(&invalid,"4","4") && !pn_fetch_add(&invalid,"8","4"));++cases;
    assert(pn_fetch_add(&invalid,"0","4"));
    assert(!pn_fetch_add(&invalid,"2","8") && !pn_fetch_add(&invalid,"0","1"));++cases;
    for (unsigned i=1;i<8;++i) { char a[24],b[24];snprintf(a,sizeof a,"%u",i*4);snprintf(b,sizeof b,"%u",i*4+4);assert(pn_fetch_add(&invalid,a,b)); }
    assert(!pn_fetch_add(&invalid,"32","36"));++cases;
    uint32_t address;
    assert(!pn_fetch_permitted(&invalid,0,1,&address));++cases;
    pn_fetch_policy={};
    allowed(0x10000000,false,false);allowed(0x10000001,true,false);
    assert(pn_fetch_add(&pn_fetch_policy,"0x1000","0x1008"));pn_fetch_config(trace_file);
    allowed(0x1000,false);allowed(0x1004,false);allowed(0x1001,false);
    allowed(0x1000,true);allowed(0x1006,true);allowed(0x1007,true);
    blocked(0xfff,false);blocked(0xfff,true);blocked(0x1008,false);blocked(0x1008,true);
    blocked(0x10000000,false);blocked(0x10000001,true);blocked(0x117ffffe,true);
    pn_fetch_policy={};assert(pn_fetch_add(&pn_fetch_policy,"0x1001","0x1005"));
    blocked(0x1000,false);blocked(0x1000,true);blocked(0x1004,false);blocked(0x1004,true);allowed(0x1002,true);
    pn_fetch_policy={};assert(pn_fetch_add(&pn_fetch_policy,"0xfffffff0","0x100000000"));
    allowed(0xfffffffc,false);allowed(0xffffffff,false);allowed(0xfffffffe,true);allowed(0xffffffff,true);
    blocked(0xffffffe0,false);blocked(0xffffffee,true);
    pn_fetch_policy={};assert(pn_fetch_add(&pn_fetch_policy,"0x1000","0x2000"));
    for (int high=0;high<2;++high)for (int type : {EX_RESET,EX_UNDEFINED,EX_SWI,EX_PREFETCH_ABORT,EX_DATA_ABORT,EX_IRQ,EX_FIQ}) {
        reset(0x10000004,true);cpu_events=0;arm.control=high?0x2000:0;
        cpu_exception(type);assert(exceptions==1);
        const arm_state before=arm;const uint32_t events=cpu_events;const int cycles=cycle_count_delta;const unsigned flushes=cache_flushes;
        const uint32_t vector=(high?0xffff0000:0)+type*4;
        assert(arm.reg[15]==vector && current_instr_size==4);
        run_loop();
        assert(exiting && pn_fetch_stopped && fetched==0 && postfetch==0 && exceptions==1);
        assert(memcmp(&before,&arm,sizeof arm)==0 && cpu_events==events && cycle_count_delta==cycles && cache_flushes==flushes);
        assert(pn_fetch_stop_pc==vector && pn_fetch_stop_cpsr==get_cpsr());++cases;
    }
    /* Actual BX state transition precedes the next fetch; the guard observes,
     * rather than manufactures, the new Thumb CPSR and target. */
    reset(0x1000,false);set_reg_bx(15,0x10000001);
    const arm_state before=arm;run_loop();
    assert(current_instr_size==2 && pn_fetch_stopped && fetched==0);
    assert(memcmp(&before,&arm,sizeof arm)==0);++cases;
    fprintf(trace_file,"{\"kind\":\"host-component-summary\",\"cases\":%u}",cases);
    fclose(trace_file);
    printf("{\"passed\":true,\"cases\":%u,\"actual_ARM_Thumb_loops\":true,\"actual_exception_transition\":true,\"firmware_executed\":false,\"synthetic_instruction_executed\":false,\"NAND_opened\":false}\n",cases);
}

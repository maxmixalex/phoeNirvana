/* Host observation, included where the old fail-stop reset callback lived.
 * No host command sets a guest register or requests a reset. The sole admitted
 * warm-reset source is the second native watchdog timeout in misc.c.
 */
#include "reset_audit.h"
#include "reset_hash/Sha256.h"
#include "core-usb-pmu-pl022-v2/interrupt.h"
static uint32_t pncx_reset_source; /* 0 absent, 1 watchdog, 2 forbidden/ambiguous */
static bool pncx_reset_in_progress;
static struct pncx_nand_reset_evidence pncx_nand_before;
static uint8_t pncx_rom_before[32],pncx_sram_before[32];
static void pncx_hash(const void *data,size_t bytes,uint8_t out[32]) {
    CSha256 state;Sha256_Init(&state);Sha256_Update(&state,(const Byte *)data,bytes);Sha256_Final(&state,out);
}
static void pncx_digest(FILE *f,const uint8_t value[32]) {
    for(unsigned i=0;i<32;i++)fprintf(f,"%02x",value[i]);
}
static void pncx_reset_refuse(const char *reason,bool effected=false) {
    if(trace_file) {
        fprintf(trace_file,"{\"kind\":\"rejected-cx-watchdog-reset\",\"reason\":\"%s\",\"effect_executed\":%s}\n",reason,effected?"true":"false");
        fflush(trace_file);
    }
    fprintf(stderr,"CX watchdog reset qualification stopped: %s\n",reason);exit(effected?97:96);
}
extern "C" void pncx_watchdog_reset_source(uint32_t control,uint32_t interrupt,uint32_t load) {
    /* A pre-existing reset request may never acquire watchdog attribution. */
    if(pncx_reset_source || (cpu_events & EVENT_RESET) || control!=3 || interrupt!=1 || !load)
        pncx_reset_source=2;
    else pncx_reset_source=1;
    if(observing && trace_file)
        fprintf(trace_file,"{\"kind\":\"cx-watchdog-reset-source\",\"source\":%u,\"control\":%u,\"interrupt\":%u,\"load\":%u}\n",pncx_reset_source,control,interrupt,load);
}
extern "C" void pncx_nonwatchdog_reset_source(uint32_t address,uint32_t value) {
    pncx_reset_source=2;
    if(observing && trace_file)
        fprintf(trace_file,"{\"kind\":\"cx-nonwatchdog-reset-source\",\"address\":%u,\"value\":%u}\n",address,value);
}
extern "C" int pncx_reset_snapshot_ready(void) {
    /* A pending source is deliberately not serialized or reconstructed. */
    return !pncx_reset_source && !pncx_reset_in_progress && !(cpu_events & EVENT_RESET);
}
extern "C" void pn_machine_reset() {
    if(!observing) {
        if(pncx_reset_source || pncx_reset_in_progress)pncx_reset_refuse("invalid-initial-cold-reset");
        return;
    }
    ++machine_resets;
    if(pncx_reset_source!=1 || !(cpu_events&EVENT_RESET) || pncx_reset_in_progress)
        pncx_reset_refuse("unqualified-reset-source");
    if(!pn_cx64_tuple(product,features,mem_areas[1].size,asic_user_flags) ||
       mem_areas[0].base!=0 || mem_areas[0].size!=0x80000 ||
       mem_areas[1].base!=0x10000000 || mem_areas[1].size!=0x4000000 ||
       mem_areas[2].base!=0xa4000000 || mem_areas[2].size!=0x20000)
        pncx_reset_refuse("CX64-memory-tuple");
    if(!pncx_nand_reset_evidence(&pncx_nand_before))pncx_reset_refuse("pending-or-unknown-NAND-transaction");
    pncx_hash(mem_areas[0].ptr,mem_areas[0].size,pncx_rom_before);
    pncx_hash(mem_areas[2].ptr,mem_areas[2].size,pncx_sram_before);
    pncx_reset_in_progress=true;
    if(trace_file) {
        fprintf(trace_file,"{\"kind\":\"cx-watchdog-reset-before\",\"scope\":\"offline-whole-machine\",\"media_sha256\":\"");
        pncx_digest(trace_file,pncx_nand_before.media_sha256);
        fprintf(trace_file,"\",\"controller_sha256\":\"");pncx_digest(trace_file,pncx_nand_before.controller_sha256);
        fprintf(trace_file,"\",\"dirty_blocks\":%u,\"raw_bytes\":%u}\n",pncx_nand_before.dirty_blocks,pncx_nand_before.raw_bytes);
        fflush(trace_file);
    }
}
extern "C" void pncx_machine_reset_after(void) {
    if(!observing)return;
    if(!pncx_reset_in_progress || pncx_reset_source!=1)pncx_reset_refuse("unpaired-reset-completion",true);
    struct pncx_nand_reset_evidence after={};uint8_t rom[32],sram[32];
    if(!pncx_nand_reset_evidence(&after) || memcmp(&after,&pncx_nand_before,sizeof after))
        pncx_reset_refuse("NAND-content-controller-or-dirty-bitmap-changed",true);
    pncx_hash(mem_areas[0].ptr,mem_areas[0].size,rom);pncx_hash(mem_areas[2].ptr,mem_areas[2].size,sram);
    if(memcmp(rom,pncx_rom_before,32)||memcmp(sram,pncx_sram_before,32))
        pncx_reset_refuse("Boot1-or-SRAM-changed",true);
    arm_state expected={};expected.control=0x00050078;expected.cpsr_low28=MODE_SVC|0xc0;
    if(memcmp(&arm,&expected,sizeof arm) || cpu_events)
        pncx_reset_refuse("CPU-or-pending-events-differ-from-reset-contract",true);
    interrupt_state irq={};irq.noninverted=~0u;irq.priority_limit[0]=irq.priority_limit[1]=8;
    if(memcmp(&intr,&irq,sizeof irq))pncx_reset_refuse("IRQ-controller-reset-contract",true);
    uint32_t ticks;uint64_t ns;
    if(!pn_phase_clock(&ticks,&ns)||ticks||ns||pn_phase_origin()!=1)
        pncx_reset_refuse("scheduler-reset-phase-contract",true);
    const uint8_t *ram=(const uint8_t *)mem_areas[1].ptr;
    for(size_t i=0;i<mem_areas[1].size;i++)if(ram[i])pncx_reset_refuse("SDRAM-not-cleared",true);
    if(trace_file) {
        fprintf(trace_file,"{\"kind\":\"cx-watchdog-reset-after\",\"effect_executed\":true,\"media_sha256\":\"");
        pncx_digest(trace_file,after.media_sha256);
        fprintf(trace_file,"\",\"controller_sha256\":\"");pncx_digest(trace_file,after.controller_sha256);
        fprintf(trace_file,"\",\"dirty_blocks\":%u,\"all_64MiB_SDRAM_zero\":true,\"Boot1_and_SRAM_preserved\":true,\"NAND_and_dirty_bitmap_preserved\":true,\"native_CPU_reset\":true,\"physical_equivalence\":false}\n",after.dirty_blocks);
        fprintf(trace_file,"{\"kind\":\"cx-watchdog-reset-scheduler\",\"phase_ticks\":%u,\"phase_ns\":%" PRIu64 ",\"IRQ_controller_matches_native_reset\":true,\"clock_rates\":[",ticks,ns);
        for(unsigned i=0;i<sizeof(sched.clock_rates)/sizeof(sched.clock_rates[0]);i++)fprintf(trace_file,"%s%u",i?",":"",sched.clock_rates[i]);
        fputs("]}\n",trace_file);
        fflush(trace_file);
    }
    pncx_reset_in_progress=false;pncx_reset_source=0;
}

/* Explicit host fixture. CPU/reset/scheduler effects are supplied by the test.
 * The optional NAND variant runs the real audit on a private mapping of the
 * immutable original NAND. No guest or whole-machine reset executes here. */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cinttypes>
#include <string>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include "cx_profile.h"
#include "core-usb-pmu-pl022-v2/emu.h"
#include "core-usb-pmu-pl022-v2/mem.h"
#include "core-usb-pmu-pl022-v2/schedule.h"
#include "core-usb-pmu-pl022-v2/interrupt.h"
#include "reset_audit.h"
arm_state arm={};mem_area_desc mem_areas[5]={};sched_state sched={};interrupt_state intr={};
uint32_t product=0x100,features=5,asic_user_flags=0,cpu_events=0;
static bool observing=true,after_fixture;
static FILE *trace_file=stdout;
static uint64_t machine_resets;
static const char *fixture_case;
extern "C" bool pn_phase_clock(uint32_t *ticks,uint64_t *ns) {
    *ticks=!strcmp(fixture_case,"phase")?1:0;*ns=0;return true;
}
extern "C" unsigned pn_phase_origin(void) {return 1;}
#ifdef PNCX_REAL_NAND_AUDIT
#include "core-usb-pmu-pl022-v2/flash.h"
static uint8_t *nand_data;
nand_state nand={};
static bool nand_controller_known=true,pncx_nand_mutation_in_progress;
static unsigned nand_cx_address_remaining;
#include "reset_nand.inc"
#else
extern "C" int pncx_nand_reset_evidence(struct pncx_nand_reset_evidence *out) {
    if(!strcmp(fixture_case,"pending-nand"))return 0;
    memset(out,0,sizeof *out);out->raw_bytes=138412032;out->dirty_blocks=17;out->controller_known=1;
    memset(out->media_sha256,0x31,32);memset(out->controller_sha256,0x47,32);
    if(after_fixture&&!strcmp(fixture_case,"media"))out->media_sha256[0]^=1;
    if(after_fixture&&!strcmp(fixture_case,"controller"))out->controller_sha256[0]^=1;
    if(after_fixture&&!strcmp(fixture_case,"dirty"))out->dirty_blocks--;
    return 1;
}
#endif
#include "reset_frontend.inc"
int main(int argc,char **argv) {
    if(argc<2)return 2;fixture_case=argv[1];
#ifdef PNCX_REAL_NAND_AUDIT
    if(argc!=3)return 2;
    int fd=open(argv[2],O_RDONLY);if(fd<0)return 10;
    nand_data=(uint8_t *)mmap(NULL,138412032,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0);close(fd);
    if(nand_data==MAP_FAILED)return 11;
    nand.metrics.page_size=2112;nand.metrics.num_pages=65536;nand.metrics.log2_pages_per_block=6;nand.state=0xff;
    if(!strcmp(fixture_case,"pending-nand"))nand.state=0x80;
    if(!strcmp(fixture_case,"pending-erase"))nand.state=0x60;
    if(!strcmp(fixture_case,"pending-address"))nand_cx_address_remaining=1;
    if(!strcmp(fixture_case,"controller-unknown"))nand_controller_known=false;
    if(!strcmp(fixture_case,"mutation-in-progress"))pncx_nand_mutation_in_progress=true;
#endif
    if(!strcmp(fixture_case,"formats")) {
        pn_cx64_tag tag=pn_cx64_identity();
        if(!pn_cx64_check_tag(0x504e0406,&tag)||pn_cx64_check_tag(0x504e0206,&tag))return 3;
        tag.words[7]=1;if(pn_cx64_check_tag(0x504e0406,&tag))return 4;return 0;
    }
    mem_areas[0]={0,0x80000,(uint8_t *)calloc(1,0x80000)};
    mem_areas[1]={0x10000000,0x4000000,(uint8_t *)calloc(1,0x4000000)};
    mem_areas[2]={0xa4000000,0x20000,(uint8_t *)calloc(1,0x20000)};
    if(!mem_areas[0].ptr||!mem_areas[1].ptr||!mem_areas[2].ptr)return 5;
    if(!strcmp(fixture_case,"snapshot-idle"))return pncx_reset_snapshot_ready()?0:7;
    if(!strcmp(fixture_case,"snapshot-event")) {cpu_events=EVENT_RESET;return pncx_reset_snapshot_ready()?7:0;}
    if(!strcmp(fixture_case,"cold")) {observing=false;pn_machine_reset();pncx_machine_reset_after();return 0;}
    if(!strcmp(fixture_case,"unknown")) {cpu_events=EVENT_RESET;pn_machine_reset();return 6;}
    if(!strcmp(fixture_case,"ASIC"))pncx_nonwatchdog_reset_source(0x900a0008,1);
    if(!strcmp(fixture_case,"prior-pending"))cpu_events=EVENT_RESET;
    pncx_watchdog_reset_source(!strcmp(fixture_case,"control")?1:!strcmp(fixture_case,"control-reserved")?7:3,
        !strcmp(fixture_case,"interrupt-clear")?0:1,!strcmp(fixture_case,"zero-load")?0:3);
    if(!strcmp(fixture_case,"snapshot-source"))return pncx_reset_snapshot_ready()?7:0;
    if(!strcmp(fixture_case,"repeated-source"))pncx_watchdog_reset_source(3,1,3);
    if(!strcmp(fixture_case,"watchdog-then-ASIC"))pncx_nonwatchdog_reset_source(0x900a0008,1);
    cpu_events|=EVENT_RESET;
    if(!strcmp(fixture_case,"snapshot-pending"))return pncx_reset_snapshot_ready()?7:0;
    if(!strcmp(fixture_case,"wrong-RAM"))mem_areas[1].size=32<<20;
    if(!strcmp(fixture_case,"wrong-product"))product=0xf0;
    pn_machine_reset();
    if(pncx_reset_snapshot_ready())return 8;
    /* Explicitly supply the expected CPU/IRQ reset result. No real model reset
     * or firmware runs in this component fixture. */
    after_fixture=true;cpu_events=0;arm.control=0x50078;arm.cpsr_low28=MODE_SVC|0xc0;
#ifdef PNCX_REAL_NAND_AUDIT
    if(!strcmp(fixture_case,"media"))nand_data[138412031]^=1;
    if(!strcmp(fixture_case,"controller"))nand.nand_col^=1;
    if(!strcmp(fixture_case,"dirty"))nand.nand_block_modified[1023]=true;
#endif
    intr.noninverted=~0u;intr.priority_limit[0]=intr.priority_limit[1]=8;
    if(!strcmp(fixture_case,"CPU"))arm.reg[0]=1;
    if(!strcmp(fixture_case,"IRQ"))intr.active=1;
    if(!strcmp(fixture_case,"SDRAM"))mem_areas[1].ptr[(64<<20)-1]=1;
    if(!strcmp(fixture_case,"Boot1"))mem_areas[0].ptr[4096]=1;
    if(!strcmp(fixture_case,"SRAM"))mem_areas[2].ptr[4096]=1;
    pncx_machine_reset_after();
    return pncx_reset_snapshot_ready()?0:9;
}

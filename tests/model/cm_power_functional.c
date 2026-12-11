/* Actual profile helpers with bounded host RAM/snapshot boundary callbacks. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cm_power.h"
uint32_t product=0x110;
bool emulate_cx2;
static struct {uint32_t disable,wake_mask;}pmu;
static struct {uint32_t status;}memctl_cx;
static unsigned power_events;
static uint8_t memory[0x4000],saved[1024];
static unsigned faults,reads,cases;
static uint32_t modes[2]={2,0},known=3;
static struct {uint32_t otgsc;}usb;
struct emu_snapshot {unsigned position,bytes;};
void *phys_mem_ptr(uint32_t address,uint32_t bytes) {
    if(address<0x10000000u || bytes>sizeof memory || address-0x10000000u>sizeof memory-bytes)return NULL;
    return memory+address-0x10000000u;
}
void pn_cm_power_fault(const char *why,uint32_t a,uint32_t v,int wr) {
    (void)why;(void)a;(void)v;(void)wr;++faults;
}
void pn_cm_sleep_event(const char *event,uint32_t reason,uint32_t mask){
    (void)event;(void)reason;(void)mask;++power_events;
}
void pn_cm_otg_retained_read(uint32_t a,uint32_t v,uint32_t missing) {
    assert(a==0xb00001a4u&&v==usb.otgsc&&missing);++reads;
}
uint32_t pn_usbmode_known_mask(void){return known;}
uint32_t pn_usbmode_value(unsigned n){return modes[n];}
bool snapshot_write(emu_snapshot *s,const void *p,int n) {
    assert(n>=0 && s->position+(unsigned)n<=sizeof saved);
    memcpy(saved+s->position,p,n);s->position+=n;s->bytes=s->position;return true;
}
bool snapshot_read(const emu_snapshot *state,void *p,int n) {
    emu_snapshot *s=(emu_snapshot *)state;
    if(n<0 || s->position+(unsigned)n>s->bytes)return false;
    memcpy(p,saved+s->position,n);s->position+=n;return true;
}
#include "cm_dma.inc"
#include "cm_sleep.inc"
#include "cm_otg.inc"
static void reset(void) {
    product=0x110;emulate_cx2=false;pmu.disable=0;faults=reads=0;
    memset(memory,0,sizeof memory);pn_cm_dma_reset();
    pn_cm_sleep_reset();pmu.wake_mask=0;memctl_cx.status=0;power_events=0;
    usb.otgsc=0x1120;modes[0]=2;modes[1]=0;known=3;
}
static void channel(unsigned n,uint32_t control,uint32_t configuration) {
    uint32_t a=0xbc000100u+n*32u;
    pn_cm_dma_write(a,0x10000000u);pn_cm_dma_write(a+4,0x10001000u);
    pn_cm_dma_write(a+12,control);pn_cm_dma_write(a+16,configuration);
}
static void unchanged_memory_failure(uint32_t a,uint32_t value) {
    uint8_t old[sizeof memory];memcpy(old,memory,sizeof old);unsigned before=faults;
    pn_cm_dma_write(a,value);assert(faults==before+1&&!memcmp(old,memory,sizeof old));++cases;
}
int main(void) {
    reset();assert(pn_cm_dma_enabled()==0&&pn_cm_dma_read(0xbc00001c)==0);++cases;
    /* Program both disabled-engine channels. Gating/HALT must not turn their
     * enable state into a fabricated zero; reset is the operation clearing it. */
    channel(0,0x8c000020u,1);channel(1,0x8c000020u,1u|(1u<<18));
    assert(!faults&&pn_cm_dma_enabled()==3);++cases;
    pmu.disable=0x08000000u;
    assert(pn_cm_dma_read(0xbc00001c)==3);++cases;
    unchanged_memory_failure(0xbc000110u,0);
    unsigned f=faults;(void)pn_cm_dma_read(0xbc000030u);assert(faults==f+1);++cases;
    pn_cm_dma_reset();assert(pn_cm_dma_read(0xbc00001c)==0);++cases;
    for(unsigned width=0;width<3;width++)for(unsigned index=0;index<2;index++) {
        reset();for(unsigned i=0;i<256;i++)memory[i]=(uint8_t)(i^0x5a);
        channel(index,0x8c000020u|(width<<18)|(width<<21),1);
        assert(pn_cm_dma_enabled()==(1u<<index));pn_cm_dma_write(0xbc000030u,1);
        assert(!faults&&!pn_cm_dma_enabled()&&!memcmp(memory,memory+0x1000,32u<<width));
        assert(pn_cm_dma_read(0xbc000014u)==(1u<<index));
        assert(pn_cm_dma_observe()->transfers==1&&pn_cm_dma_observe()->bytes==(32u<<width));
        pn_cm_dma_write(0xbc000008u,1u<<index);assert(!pn_cm_dma_read(0xbc000014u));++cases;
    }
    reset();memory[0]=0xa7;channel(0,0x88000020u,1);pn_cm_dma_write(0xbc000030,1);
    for(unsigned i=0;i<32;i++)assert(memory[0x1000+i]==0xa7);
    assert(!faults);++cases;
    reset();for(unsigned i=0;i<32;i++)memory[i]=(uint8_t)i;
    channel(0,0x84000020u,1);pn_cm_dma_write(0xbc000030,1);
    assert(memory[0x1000]==31&&!faults);++cases;
    reset();channel(0,0x8c000020u,1|(1u<<18));pn_cm_dma_write(0xbc000030,1);
    assert(pn_cm_dma_enabled()==1&&!pn_cm_dma.transfers);pn_cm_dma_write(0xbc000110,1);
    assert(!pn_cm_dma_enabled()&&pn_cm_dma.transfers==1&&!faults);++cases;
    for(uint32_t bad=2;bad<=0x10000u;bad<<=1) {
        reset();unchanged_memory_failure(0xbc000110u,bad);
    }
    reset();unchanged_memory_failure(0xbc000108u,0x10002000u);
    unchanged_memory_failure(0xbc000030u,2);
    for(unsigned width=3;width<8;width++) {
        reset();channel(0,0x8c000020u|(width<<18)|(width<<21),1);
        unchanged_memory_failure(0xbc000030u,1);
    }
    reset();channel(0,0x8c000020u,0);pn_cm_dma_write(0xbc000100u,0x11fffff0u);
    pn_cm_dma_write(0xbc000110u,1);unchanged_memory_failure(0xbc000030u,1);
    reset();channel(0,0x8c000020u,0);pn_cm_dma_write(0xbc000104u,0x80000000u);
    pn_cm_dma_write(0xbc000110u,1);unchanged_memory_failure(0xbc000030u,1);
    reset();pn_cm_dma_read(0xbc000fe0u);assert(faults==1);++cases; /* No invented PID. */
    reset();pn_cm_dma_read(0xbc00001du);assert(faults==1);++cases;
    reset();pn_cm_dma.known=0;pn_cm_dma_read(0xbc00001cu);assert(faults==1);++cases;
    reset();channel(1,0x8c000020u,1|(1u<<18));emu_snapshot s={0};
    assert(pn_cm_dma_suspend(&s));unsigned bytes=s.bytes;struct pn_cm_dma_state before=pn_cm_dma;
    pn_cm_dma_reset();s.position=0;assert(pn_cm_dma_resume(&s)&&!memcmp(&before,&pn_cm_dma,sizeof before));++cases;
    for(unsigned n=0;n<bytes;n++) {
        s.position=0;s.bytes=n;struct pn_cm_dma_state old=pn_cm_dma;
        assert(!pn_cm_dma_resume(&s)&&!memcmp(&old,&pn_cm_dma,sizeof old));++cases;
    }
    s.position=0;s.bytes=bytes;saved[0]^=1;
    assert(!pn_cm_dma_resume(&s));saved[0]^=1;++cases;
    for(unsigned mode=0;mode<=2;mode+=2)for(unsigned gates=1;gates<8;gates++) {
        reset();modes[0]=mode;
        assert(pn_cm_otg_status_domain(0xb00001a4,4,0,gates)&&reads==1);++cases;
    }
    reset();assert(!pn_cm_otg_status_domain(0xb00001a4,4,1,7));++cases;
    for(unsigned width=1;width<4;width++) {assert(!pn_cm_otg_status_domain(0xb00001a4,width,0,7));++cases;}
    assert(!pn_cm_otg_status_domain(0xb40001a4,4,0,7));++cases;
    for(unsigned mode=1;mode<4;mode+=2) {modes[0]=mode;assert(!pn_cm_otg_status_domain(0xb00001a4,4,0,7));++cases;}
    reset();known=0;assert(!pn_cm_otg_status_domain(0xb00001a4,4,0,7));++cases;
    /* The normal ON IRQ mask is deliberately absent from the deep-wake API.
     * No low-power entry may be synthesized before actual DMC sleep. */
    reset();pn_cm_sleep_on_pressed();assert(!pn_cm_sleep_wake_pending()&&!power_events);++cases;
    pn_cm_sleep_command(0x3a);assert(faults==1&&!pn_cm_sleep_blocks());++cases;
    reset();memctl_cx.status=3;channel(0,0x8c000020u,1|(1u<<18));
    pn_cm_sleep_command(0x3a);assert(faults==1&&!pn_cm_sleep_blocks());++cases;
    reset();memctl_cx.status=3;pn_cm_sleep_ack(0x2000);assert(!pn_cm_sleep_reason());++cases;
    pn_cm_sleep_command(0x3a);assert(pn_cm_sleep_blocks()&&!pn_cm_sleep_wake_pending());++cases;
    pmu.wake_mask=0x8020;pn_cm_sleep_on_pressed();
    assert(pn_cm_sleep_blocks()&&!pn_cm_sleep_wake_pending()&&!pn_cm_sleep_reason());++cases;
    pmu.wake_mask=0xa020;pn_cm_sleep_on_pressed();
    assert(!pn_cm_sleep_blocks()&&pn_cm_sleep_wake_pending()&&pn_cm_sleep_reason()==0x2000);++cases;
    assert(pn_cm_sleep_observe()->entries==1&&pn_cm_sleep_observe()->wakes==1&&
           pn_cm_sleep_observe()->masked_on==1&&power_events==2);++cases;
    pn_cm_sleep_wfi_completed();assert(!pn_cm_sleep_wake_pending());++cases;
    pn_cm_sleep_on_pressed();assert(pn_cm_sleep_observe()->wakes==1);++cases;
    pn_cm_sleep_ack(0x1fff);assert(pn_cm_sleep_reason()==0x2000);++cases;
    pn_cm_sleep_ack(0x2000);assert(!pn_cm_sleep_reason());++cases;
    pn_cm_sleep_command(0x3a);s.position=s.bytes=0;assert(pn_cm_sleep_suspend(&s));bytes=s.bytes;
    struct pn_cm_sleep_state asleep=*pn_cm_sleep_observe();
    pn_cm_sleep_reset();s.position=0;assert(pn_cm_sleep_resume(&s)&&pn_cm_sleep_blocks());++cases;
    for(unsigned n=0;n<bytes;n++){
        s.position=0;s.bytes=n;assert(!pn_cm_sleep_resume(&s));
        assert(!memcmp(&asleep,pn_cm_sleep_observe(),sizeof asleep));++cases;
    }
    s.position=0;s.bytes=bytes;saved[0]^=1;assert(!pn_cm_sleep_resume(&s));++cases;
    printf("{\"passed\":true,\"cases\":%u,\"actual_profile_helpers\":true,\"NAND_or_guest_opened\":false,\"hardware_identity_proven\":false}\n",cases);
}

/* Functional CM low-power wake domain. The 0x3a command and W1C reason
 * register are documented by the original Hackspire hardware investigation.
 * Bit 13 as ON wake is an explicit integration inference, not a TI pin claim.
 * This is separate from the normal ON interrupt mask and never clears an IRQ.
 * Only a real ON edge can satisfy this profile's deep-sleep wake request.
 * RTC/USB wake, physical clock stopping and oscillator delays are unsupported. */
#include "cm_power.h"
static struct pn_cm_sleep_state pn_cm_sleep;
const struct pn_cm_sleep_state *pn_cm_sleep_observe(void){return &pn_cm_sleep;}
void pn_cm_sleep_reset(void){
    memset(&pn_cm_sleep,0,sizeof pn_cm_sleep);
    pn_cm_sleep.known=1;pn_cm_sleep.reason=0x2000; /* Cold power-on reason. */
}
uint32_t pn_cm_sleep_reason(void){return pn_cm_sleep.reason;}
void pn_cm_sleep_ack(uint32_t value){pn_cm_sleep.reason&=~value;}
void pn_cm_sleep_command(uint32_t value){
    if(product!=0x110 || emulate_cx2 || value!=0x3au ||
       pn_cm_sleep.known!=1 || memctl_cx.status!=3 || pn_cm_dma_enabled()){
        pn_cm_power_fault("unsupported-low-power-entry",0x900b000cu,value,1);return;
    }
    if(pn_cm_sleep.armed || pn_cm_sleep.wake_pending){
        pn_cm_power_fault("low-power-entry-already-pending",0x900b000cu,value,1);return;
    }
    pn_cm_sleep.armed=1;pn_cm_sleep.command=value;++pn_cm_sleep.entries;
    pn_cm_sleep_event("enter",pn_cm_sleep.reason,pmu.wake_mask);
}
void pn_cm_sleep_on_pressed(void){
    if(!pn_cm_sleep.armed)return;
    if(!(pmu.wake_mask&0x2000u)){++pn_cm_sleep.masked_on;return;}
    pn_cm_sleep.reason|=0x2000u;pn_cm_sleep.armed=0;
    pn_cm_sleep.wake_pending=1;++pn_cm_sleep.wakes;
    pn_cm_sleep_event("ON-wake",pn_cm_sleep.reason,pmu.wake_mask);
}
bool pn_cm_sleep_blocks(void){return pn_cm_sleep.armed!=0;}
bool pn_cm_sleep_wake_pending(void){return pn_cm_sleep.wake_pending!=0;}
void pn_cm_sleep_wfi_completed(void){pn_cm_sleep.wake_pending=0;}
bool pn_cm_sleep_suspend(emu_snapshot *s){
    const uint32_t h[4]={0x504c5343u,1u,sizeof pn_cm_sleep,0};
    return pn_cm_sleep.known==1 && snapshot_write(s,h,sizeof h) &&
        snapshot_write(s,&pn_cm_sleep,sizeof pn_cm_sleep);
}
bool pn_cm_sleep_resume(const emu_snapshot *s){
    uint32_t h[4];struct pn_cm_sleep_state n;
    if(!snapshot_read(s,h,sizeof h)||h[0]!=0x504c5343u||h[1]!=1||h[2]!=sizeof n||h[3]||
       !snapshot_read(s,&n,sizeof n)||n.known!=1||n.armed>1||n.wake_pending>1||
       (n.armed&&n.wake_pending)||n.reason&~0x1ffffffu||
       (n.command && n.command!=0x3a)||n.wakes>n.entries)return false;
    pn_cm_sleep=n;return true;
}

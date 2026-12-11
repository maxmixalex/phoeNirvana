/* Real copied USB/PMU/IRQ code; host callbacks only. No NAND or guest. */
#define main vbus_baseline_main
#define pn_usb_pmu_fault baseline_unexpected_gate_fault
#include "usb_cable.c"
#undef main
#undef pn_usb_pmu_fault

bool pn_gated_otg_diagnostic_enabled;
static unsigned gate_faults, diagnostic_reads;
static uint32_t last_address,last_value,last_missing;
void pn_usb_pmu_fault(uint32_t a,uint32_t v,uint32_t w,int wr,uint32_t m) {
    (void)a;(void)v;(void)w;(void)wr;(void)m;++gate_faults;
}
void pn_gated_otg_diagnostic_read(uint32_t a,uint32_t v,uint32_t m) {
    ++diagnostic_reads;last_address=a;last_value=v;last_missing=m;
}
uint8_t bad_read_byte(uint32_t a) {(void)a;impossible();return 0;}
uint16_t bad_read_half(uint32_t a) {(void)a;impossible();return 0;}
void bad_write_byte(uint32_t a,uint8_t v) {(void)a;(void)v;impossible();}
void bad_write_half(uint32_t a,uint16_t v) {(void)a;(void)v;impossible();}

static void gated(unsigned missing) {
    base(0x1f000000);gate_faults=diagnostic_reads=0;
    pn_gated_otg_diagnostic_enabled=true;
    pmu.disable2=((missing&1)?4:0)|((missing&2)?0x400:0);
    pmu.disable=(missing&4)?0x20:0;
}
static void rejected_read(uint32_t address) {
    usb_state b=usb;arm_state c=arm;interrupt_state d=intr;
    unsigned g=gate_faults,n=diagnostic_reads;
    assert(usb_read_word(address)==0 && gate_faults==g+1 && diagnostic_reads==n);
    assert(!memcmp(&b,&usb,sizeof b)&&!memcmp(&c,&arm,sizeof c)&&!memcmp(&d,&intr,sizeof d));++tests;
}
int main(void) {
    vbus_baseline_main(); /* Runs the actual 87-case VBUS/timer baseline too. */
    assert(!gate_faults&&!diagnostic_reads);
    for(unsigned mode=0;mode<=2;mode+=2)
    for(unsigned missing=1;missing<8;++missing) for(unsigned low=0;low<2;++low) {
        gated(0);usb_write_word(0xb00001a8,mode);
        pmu.disable2=((missing&1)?4:0)|((missing&2)?0x400:0);
        pmu.disable=(missing&4)?0x20:0;
        usb.otgsc=(usb.otgsc&~0x1f00u)|(low?0x1100:0xf00);
        usb_state b=usb;arm_state c=arm;interrupt_state d=intr;struct pmu_state p=pmu;
        assert(usb_read_word(0xb00001a4)==b.otgsc && !gate_faults && diagnostic_reads==1);
        assert(last_address==0xb00001a4&&last_value==b.otgsc&&last_missing==missing);
        assert(!memcmp(&b,&usb,sizeof b)&&!memcmp(&c,&arm,sizeof c)&&
               !memcmp(&d,&intr,sizeof d)&&!memcmp(&p,&pmu,sizeof p));++tests;
        pn_gated_otg_diagnostic_enabled=false;rejected_read(0xb00001a4);
    }
    gated(0);assert(usb_read_word(0xb00001a4)==usb.otgsc&&!diagnostic_reads&&!gate_faults);++tests;
    gated(7);rejected_read(0xb0000140);rejected_read(0xb00001a0);
    pmu.disable|=0x40;pmu.disable2|=0x808;rejected_read(0xb40001a4);
    gated(7);usb_state before=usb;
    usb_write_word(0xb00001a4,0xffffffff);assert(gate_faults==1&&!diagnostic_reads&&!memcmp(&before,&usb,sizeof before));++tests;
    assert(usb_read_byte(0xb00001a4)==0&&gate_faults==2);++tests;
    assert(usb_read_half(0xb00001a4)==0&&gate_faults==3);++tests;
    gated(7);product=0x100;rejected_read(0xb00001a4);
    for(unsigned bits=0;bits<32;++bits) if(bits!=0xf&&bits!=0x11) {
        gated(7);usb.otgsc=(usb.otgsc&~0x1f00u)|(bits<<8);rejected_read(0xb00001a4);
    }
    for(unsigned mode=1;mode<4;mode+=2){
        gated(0);usb_write_word(0xb00001a8,mode);pmu.disable=0x20;rejected_read(0xb00001a4);
    }
    for(unsigned mode=1;mode<4;++mode){
        gated(0);usb_write_word(0xb40001a8,mode);pmu.disable=0x20;rejected_read(0xb00001a4);
    }
    gated(7);emu_snapshot old={0};old.header.version=SNAPSHOT_VER;
    assert(pn_usbmode_resume(&old));rejected_read(0xb00001a4);
    printf("{\"passed\":true,\"cases\":%u,\"original_VBUS_baseline_cases_included\":87,"
        "\"default_gate_fault_preserved\":true,\"guest_executed\":false,\"NAND_opened\":false,"
        "\"physical_accessibility_verified\":false}\n",tests);
    return 0;
}

/* Host executes production adapter and borrow, with explicit bus fixtures. */
#define main borrow_component_tests
#include "cm_power_borrow.c"
#undef main
#include "pn_cm_power_adapter.h"
#include <stddef.h>
_Static_assert(sizeof(struct pn_cm_power_state)==136,"CM interrupt-resume ABI");
_Static_assert(offsetof(struct pn_cm_power_state,vic_enable)==128,"CM VIC ABI offset");
static struct pn_cm_power_state state;
static uint32_t pmu[10],gpio,mmio_writes,bus_fail_write,bus_fail_read;
#define VIC 0xdc000000u
static uint32_t vic[0x300/4],bus_reads,fail_read_number,corrupt_read_number,vic_writes;
static uint32_t route_address(unsigned i){
 assert(i<34);return VIC+(i==0?0x0c:i==1?0x34:i<18?0x100+4*(i-2):0x200+4*(i-18));
}
static int busrd(void *ctx,uint32_t a,uint32_t *v){
 (void)ctx;++bus_reads;if(a==bus_fail_read||bus_reads==fail_read_number)return 0;
 if(a>=VIC&&a<VIC+sizeof vic){
  unsigned allowed=a==VIC+0x10;
  for(unsigned i=0;i<34;i++)allowed|=a==route_address(i);
  assert(allowed);*v=vic[(a-VIC)/4];
 }else if(a==0x90000154u)*v=gpio;
 else{assert(a>=0x900b0000u&&a<0x900b0028u&&!(a&3u));*v=pmu[(a-0x900b0000u)/4];}
 if(bus_reads==corrupt_read_number)*v^=1;
 return 1;
}
static int buswr(void *ctx,uint32_t a,uint32_t v){
 (void)ctx;++mmio_writes;if(mmio_writes==bus_fail_write)return 0;
 if(a>=VIC&&a<VIC+sizeof vic){assert(a==VIC+0x10);vic[4]|=v;++vic_writes;return 1;}
 if(a==0x90000154u){gpio=v;return 1;}
 assert(a==0x900b0004u||a==0x900b0008u||a==0x900b0018u||a==0x900b0020u);
 if(a==0x900b0008u)pmu[2]&=~v;else pmu[(a-0x900b0000u)/4]=v;
 return 1;
}
static const struct pn_cm_power_bus power_bus={0,busrd,buswr};
static const unsigned char identity_vector[64]={
 0x50,0x4e,0x50,0x49,0x01,0x00,0x40,0x00,0x02,0,0,0,0x11,0,0,0,
 0x10,0x01,0,0,0x11,0x80,0x01,0xfe,0,0,0,0x02,0x01,0x01,0,0x10,
 0xb0,0xc6,0x2d,0x10,0x03,0xf0,0x28,0x51,0x67,0x45,0x23,0x01,0xef,0xcd,0xab,0x89,
 2,0,0,0,0,0x10,0,0,0xfb,0x57,0x36,0x86,0x05,0xa8,0xc9,0x79};
static void initialize(void){
 setup();memset(&state,0,sizeof state);memset(pmu,0,sizeof pmu);
 struct pn_platform_identity p;memcpy(&p,identity_vector,sizeof p);
 assert(pn_cm_adapter_capture(&state,&p,0x01234567,0x89abcdef));
 /* Overwrite the temporary source to establish copy ownership. */
 memset(&p,0x55,sizeof p);assert(pn_platform_identity_valid(&state.identity));
 pmu[0]=pmu[9]=clock_word;pmu[6]=0x0c000a7d;pmu[8]=0xc1c;gpio=0x44;
 mmio_writes=bus_fail_write=bus_fail_read=0;
 memset(vic,0,sizeof vic);vic[4]=0xc0082;
 for(unsigned i=0;i<34;i++)vic[(route_address(i)-VIC)/4]=0x12340000u+i;
 bus_reads=fail_read_number=corrupt_read_number=vic_writes=0;
}
static int prepare(void){return pn_cm_adapter_prepare(&state,&memory,&power_bus,&pre);}
static void refused(int expected){assert(prepare()==expected);assert(!writes&&!mmio_writes);
 assert(!memcmp(old_sram,sram,sizeof sram));++cases;}
static void native_restore_fixture(void){
 /* Only explicit host fixture setup; no Boot1 or native execution claim. */
 for(unsigned j=0;j<5;j++)memcpy(loc(starts[j],sizes[j]),loc(backups[j],sizes[j]),sizes[j]);
 vic[4]=0;pmu[6]=pmu[8]=0;gpio|=2;pmu[2]=0x2000;
}
static void context_restored(void){
 initialize();assert(!prepare());native_restore_fixture();
 assert(!pn_cm_adapter_restore(&state,&power_bus));
 assert(state.phase==PN_CM_ADAPTER_RESTORING&&!state.completed&&!state.borrowed.state&&!vic[4]&&!vic_writes);
}
static void restoring(void){
 context_restored();
 assert(!pn_cm_adapter_wake_query(&state,0x2000,PN_CM_ADAPTER_RESTORING));
 assert(state.phase==PN_CM_ADAPTER_QUERY_CHECKED&&!state.completed);
}
static void resume_refused(int expected,unsigned attempted_writes){
 unsigned before=mmio_writes,generation=state.generation,completed=state.completed,phase=state.phase;
 assert(pn_cm_adapter_resume_irqs(&state,&power_bus)==expected);
 assert(state.phase==phase&&state.completed==completed&&state.generation==generation&&state.last_error==expected);
 assert(mmio_writes==before+attempted_writes&&!memcmp(old_sram,sram,sizeof sram));++cases;
}
static void interrupt_controls(void){
 initialize();vic[4]=0;refused(PN_CM_ADAPTER_VERIFY);
 for(unsigned i=0;i<35;i++){
  initialize();bus_fail_read=i?route_address(i-1):VIC+0x10;refused(PN_CM_ADAPTER_BUS);
 }
 for(unsigned i=0;i<34;i++){
  restoring();vic[(route_address(i)-VIC)/4]^=1;resume_refused(PN_CM_ADAPTER_VERIFY,0);
 }
 /* Every pre-write read, and the distinct readback after the only W1S write. */
 for(unsigned i=1;i<=36;i++){
  restoring();fail_read_number=bus_reads+i;resume_refused(PN_CM_ADAPTER_BUS,i==36);
  assert(vic[4]==(i==36?0xc0082u:0u));
 }
 restoring();corrupt_read_number=bus_reads+36;resume_refused(PN_CM_ADAPTER_BUS,1);
 assert(vic[4]==0xc0082); /* Failed readback is not a hardware rollback claim. */
 restoring();bus_fail_write=mmio_writes+1;resume_refused(PN_CM_ADAPTER_BUS,1);assert(!vic[4]);
 restoring();vic[4]=1;resume_refused(PN_CM_ADAPTER_VERIFY,0);
 restoring();state.identity_crc^=1;resume_refused(PN_CM_ADAPTER_IDENTITY,0);
 restoring();state.generation^=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 restoring();state.saved_crc^=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 restoring();state.vic_enable^=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 restoring();state.vic_routing_crc^=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 for(unsigned i=0;i<5;i++){
  restoring();
  uint32_t *saved[]={&state.wake_mask,&state.gate18,&state.gate20,&state.gpio154,&state.clock};
  *saved[i]^=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 }
 restoring();state.borrowed.state=1;resume_refused(PN_CM_ADAPTER_STATE,0);
 for(unsigned phase=0;phase<=7;phase++)if(phase!=PN_CM_ADAPTER_QUERY_CHECKED){
  restoring();state.phase=phase;resume_refused(PN_CM_ADAPTER_STATE,0);
 }
 restoring();unsigned before=mmio_writes;
 assert(pn_cm_adapter_resume_irqs(&state,NULL)==PN_CM_ADAPTER_STATE);
 assert(state.phase==PN_CM_ADAPTER_QUERY_CHECKED&&!state.completed&&mmio_writes==before);++cases;
 assert(pn_cm_adapter_resume_irqs(NULL,&power_bus)==PN_CM_ADAPTER_IDENTITY&&mmio_writes==before);++cases;
 struct pn_cm_power_bus invalid=power_bus;invalid.write32=NULL;
 assert(pn_cm_adapter_resume_irqs(&state,&invalid)==PN_CM_ADAPTER_STATE&&mmio_writes==before);++cases;
 /* No completion or VIC enable before all four early restore writes read back. */
 for(unsigned i=1;i<=4;i++){
  initialize();assert(!prepare());native_restore_fixture();bus_fail_write=mmio_writes+i;
  assert(pn_cm_adapter_restore(&state,&power_bus)==PN_CM_ADAPTER_BUS);
  assert(state.phase==PN_CM_ADAPTER_ARMED&&!state.completed&&!vic[4]&&!vic_writes);++cases;
 }
 for(unsigned i=1;i<=4;i++){
  initialize();assert(!prepare());native_restore_fixture();fail_read_number=bus_reads+2+i;
  assert(pn_cm_adapter_restore(&state,&power_bus)==PN_CM_ADAPTER_BUS);
  assert(state.phase==PN_CM_ADAPTER_ARMED&&!state.completed&&!vic[4]&&!vic_writes);++cases;
 }
}
static void query_refused(uint32_t reason,uint32_t requested,int expected){
 struct pn_cm_power_state before=state;
 unsigned reads_before=bus_reads,writes_before=mmio_writes;
 assert(pn_cm_adapter_wake_query(&state,reason,requested)==expected);
 before.last_error=expected;
 assert(!memcmp(&before,&state,sizeof state));
 assert(bus_reads==reads_before&&mmio_writes==writes_before);++cases;
}
static void query_controls(void){
 assert(pn_platform_identity_crc32("123456789",9)==0xcbf43926u);
 assert(pn_platform_identity_crc32("",0)==0);cases+=2;
 for(unsigned late=0;late<2;late++){
  uint32_t phase=late?PN_CM_ADAPTER_QUERY_PENDING:PN_CM_ADAPTER_RESTORING;
  for(unsigned reason=0;reason<5;reason++){
   const uint32_t reasons[]={0,1,0x2001,0x4000,~0u};
   context_restored();if(late){assert(!pn_cm_adapter_wake_query(&state,0x2000,3));assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));}
   query_refused(reasons[reason],phase,PN_CM_ADAPTER_VERIFY);
  }
  for(unsigned bad=0;bad<10;bad++){
   context_restored();if(late){assert(!pn_cm_adapter_wake_query(&state,0x2000,3));assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));}
   switch(bad){
    case 0:state.identity_crc^=1;break;
    case 1:state.saved_crc^=1;break;
    case 2:state.borrowed.state=1;break;
    case 3:state.last_error=PN_CM_ADAPTER_VERIFY;break;
    case 4:state.generation=0;break;
    case 5:state.completed=~0u;break;
    case 6:state.completed=late?0:1;break;
    case 7:state.phase=PN_CM_ADAPTER_READY;break;
    case 8:state.phase=PN_CM_ADAPTER_QUERY_CHECKED;break;
    case 9:state.vic_enable^=1;break;
   }
   query_refused(0x2000,phase,bad?PN_CM_ADAPTER_STATE:PN_CM_ADAPTER_IDENTITY);
  }
 }
 for(unsigned phase=0;phase<8;phase++)if(phase!=PN_CM_ADAPTER_RESTORING){
  context_restored();query_refused(0x2000,phase,PN_CM_ADAPTER_STATE);
 }
 restoring();query_refused(0x2000,3,PN_CM_ADAPTER_STATE);
 restoring();query_refused(0x2000,5,PN_CM_ADAPTER_STATE);
 context_restored();unsigned before=mmio_writes;
 assert(pn_cm_adapter_wake_query(NULL,0x2000,3)==PN_CM_ADAPTER_IDENTITY&&mmio_writes==before);++cases;
 initialize();pre.dma_enabled=1;assert(prepare()==PN_CM_POWER_GUARD);
 query_refused(0x2000,5,PN_CM_ADAPTER_STATE); /* No sleep: stale ON cannot turn into wake. */
 /* The unsigned equality guard preserves the last non-wrapping cycle. */
 initialize();state.generation=state.completed=~0u-1u;
 assert(!prepare());native_restore_fixture();assert(!pn_cm_adapter_restore(&state,&power_bus));
 assert(!pn_cm_adapter_wake_query(&state,0x2000,3));
 assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
 assert(!pn_cm_adapter_wake_query(&state,0x2000,5));
 assert(state.generation==~0u&&state.completed==~0u&&state.phase==PN_CM_ADAPTER_READY);++cases;
 assert(prepare()==PN_CM_ADAPTER_STATE);++cases;
}
static void cancel_fixture(unsigned failure){
 initialize();
 switch(failure){
  case 0:pre.dma_enabled=1;break;
  case 1:fail_read=17;break;
  case 2:fail_write=17;break;
  case 3:fail_publish=1;break;
  case 4:bus_fail_read=0x900b0018;break;
  case 5:pmu[9]^=1;break;
  case 6:bus_fail_write=1;break;
  case 7:pmu[2]=0x2000;bus_fail_write=2;break;
 }
 int rc=prepare();assert(rc<0&&rc!=PN_CM_POWER_ROLLBACK);
 assert(!state.generation&&!state.completed&&!state.borrowed.state);
 assert(!memcmp(old_sram,sram,sizeof sram)&&!pmu[1]);
 assert(pn_cm_adapter_cancel(&state,rc));
 assert(state.phase==PN_CM_ADAPTER_CANCEL_PENDING&&state.last_error==rc);
 bus_fail_read=bus_fail_write=fail_read=fail_write=fail_publish=0;
}
static void cancel_controls(void){
 for(unsigned failure=0;failure<8;failure++){
  cancel_fixture(failure);int rc=state.last_error;unsigned reads_before=bus_reads,writes_before=mmio_writes;
  assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
  assert(state.phase==PN_CM_ADAPTER_CANCEL_UNWOUND&&state.last_error==rc);
  /* A cancellation never consumes even a stale/unknown reason as an enum. */
  assert(pn_cm_adapter_wake_query(&state,~0u,PN_CM_ADAPTER_QUERY_PENDING)==1);
  assert(state.phase==PN_CM_ADAPTER_READY&&state.last_error==rc&&!state.generation&&!state.completed);
  assert(bus_reads==reads_before&&mmio_writes==writes_before&&vic[4]==0xc0082);++cases;
 }
 cancel_fixture(0);query_refused(0x2000,3,PN_CM_ADAPTER_STATE);
 cancel_fixture(0);query_refused(0x2000,5,PN_CM_ADAPTER_STATE); /* Must unwind first. */
 cancel_fixture(0);assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
 query_refused(0x2000,3,PN_CM_ADAPTER_STATE);
 for(unsigned bad=0;bad<7;bad++){
  cancel_fixture(0);
  switch(bad){
   case 0:state.saved_crc^=1;break;
   case 1:state.identity_crc^=1;break;
   case 2:state.borrowed.state=1;break;
   case 3:state.completed=1;break;
   case 4:state.last_error=PN_CM_POWER_ROLLBACK;break;
   case 5:state.last_error=PN_CM_ADAPTER_STATE;break;
   case 6:state.last_error=PN_CM_ADAPTER_IDENTITY;break;
  }
  resume_refused(bad==1?PN_CM_ADAPTER_IDENTITY:PN_CM_ADAPTER_STATE,0);
 }
 for(unsigned bad=0;bad<7;bad++){
  initialize();pre.dma_enabled=1;int rc=prepare();assert(rc==PN_CM_POWER_GUARD);
  switch(bad){
   case 0:state.identity_crc^=1;break;
   case 1:state.borrowed.state=1;break;
   case 2:state.generation=1;break;
   case 3:state.phase=PN_CM_ADAPTER_ARMED;break;
   case 4:state.last_error=rc=PN_CM_POWER_ROLLBACK;break;
   case 5:state.last_error=rc=PN_CM_ADAPTER_STATE;break;
   case 6:state.last_error=rc=PN_CM_ADAPTER_IDENTITY;break;
  }
  struct pn_cm_power_state before=state;
  assert(!pn_cm_adapter_cancel(&state,rc)&&!memcmp(&before,&state,sizeof state));++cases;
 }
 /* A cancelled attempt does not poison the next real generation. */
 cancel_fixture(7);assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
 assert(pn_cm_adapter_wake_query(&state,0,5)==1);
 assert(!prepare()&&state.generation==1&&!state.completed);
 native_restore_fixture();assert(!pn_cm_adapter_restore(&state,&power_bus));
 assert(!pn_cm_adapter_wake_query(&state,0x2000,3));
 assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
 assert(!pn_cm_adapter_wake_query(&state,0x2000,5));
 assert(state.phase==PN_CM_ADAPTER_READY&&state.generation==1&&state.completed==1&&!state.last_error);++cases;
}
static void native_reject_controls(void);
int main(void){
 borrow_component_tests();unsigned baseline=cases;
 initialize();struct pn_platform_identity p=state.identity;
 assert(!pn_cm_adapter_capture(&state,&p,0x01234567,0x89abcdef));++cases;
 memset(&state,0,sizeof state);assert(!pn_cm_adapter_capture(&state,&p,0,0));assert(!state.magic);++cases;
 assert(!pn_cm_adapter_capture(&state,(void *)&state,0,0));assert(!state.magic);++cases;
 initialize();state.identity.manufacturing_crc32^=1;refused(PN_CM_ADAPTER_IDENTITY);
 initialize();state.identity_crc^=1;refused(PN_CM_ADAPTER_IDENTITY);
 initialize();pre.cpsr=0x13;refused(PN_CM_POWER_GUARD);
 initialize();pre.dma_enabled=1;refused(PN_CM_POWER_GUARD);
 initialize();pre.lcd_control|=1;refused(PN_CM_POWER_GUARD);
 initialize();pre.asic=0x102;refused(PN_CM_ADAPTER_STATE);
 initialize();pmu[9]^=1;refused(PN_CM_ADAPTER_VERIFY);
 initialize();pmu[1]=1;refused(PN_CM_ADAPTER_VERIFY);
 initialize();pmu[2]=4;refused(PN_CM_ADAPTER_VERIFY);
 initialize();bus_fail_read=0x900b0018;refused(PN_CM_ADAPTER_BUS);
 initialize();fail_write=17;assert(prepare()==PN_CM_POWER_WRITE&&!mmio_writes);
 assert(!memcmp(old_sram,sram,sizeof sram));++cases;
 initialize();bus_fail_write=1;assert(prepare()==PN_CM_ADAPTER_BUS);
 assert(!pmu[1]&&!state.borrowed.state&&!memcmp(old_sram,sram,sizeof sram));++cases;
 initialize();pmu[2]=1u<<13;bus_fail_write=2;assert(prepare()==PN_CM_ADAPTER_BUS);
 assert(!pmu[1]&&!state.borrowed.state&&!memcmp(old_sram,sram,sizeof sram));++cases;
 initialize();assert(!prepare());unsigned before=mmio_writes;assert(prepare()==PN_CM_ADAPTER_STATE);
 assert(mmio_writes==before);++cases;
 initialize();assert(!prepare());state.gate18^=1;before=mmio_writes;
 assert(pn_cm_adapter_restore(&state,&power_bus)==PN_CM_ADAPTER_STATE&&mmio_writes==before);++cases;
 initialize();assert(!prepare());pmu[9]^=1;before=mmio_writes;
 assert(pn_cm_adapter_restore(&state,&power_bus)==PN_CM_ADAPTER_VERIFY&&mmio_writes==before);++cases;
 initialize();
 for(unsigned cycle=0;cycle<2;cycle++){
  pmu[6]=0x12345678u+cycle;pmu[8]=0x00200200u+cycle;gpio=0x24u+cycle;
  vic[4]=cycle?0x40002:0xc0082;vic[(route_address(1)-VIC)/4]^=cycle;
  uint32_t g18=pmu[6],g20=pmu[8],g=gpio,enable=vic[4],routing[sizeof vic/sizeof *vic];
  memcpy(routing,vic,sizeof vic);
  assert(!prepare()&&state.phase==PN_CM_ADAPTER_ARMED&&pmu[1]==0x2000);
  assert(state.generation==cycle+1&&state.completed==cycle);
  native_restore_fixture();
  assert(!pn_cm_adapter_restore(&state,&power_bus));
  assert(pmu[6]==g18&&pmu[8]==g20&&gpio==g&&!pmu[1]);
  assert(state.phase==PN_CM_ADAPTER_RESTORING&&state.completed==cycle&&!vic[4]);
  assert(!pn_cm_adapter_wake_query(&state,0x2000,PN_CM_ADAPTER_RESTORING));
  assert(state.phase==PN_CM_ADAPTER_QUERY_CHECKED&&state.completed==cycle);
  before=mmio_writes;assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
  assert(mmio_writes==before+1&&vic[4]==enable&&!memcmp(routing,vic,sizeof vic));
  assert(state.phase==PN_CM_ADAPTER_QUERY_PENDING&&state.completed==cycle+1);
  assert(!pn_cm_adapter_wake_query(&state,0x2000,PN_CM_ADAPTER_QUERY_PENDING));
  assert(state.phase==PN_CM_ADAPTER_READY&&state.completed==cycle+1);
  assert(!memcmp(old_sram,sram,sizeof sram));++cases;
  before=mmio_writes;assert(pn_cm_adapter_resume_irqs(&state,&power_bus)==PN_CM_ADAPTER_STATE);
  assert(state.completed==cycle+1&&mmio_writes==before);++cases;
 }
 unsigned legacy_and_cycles=cases-baseline;interrupt_controls();unsigned irqs=cases-baseline-legacy_and_cycles;
 unsigned query_start=cases;query_controls();unsigned queries=cases-query_start,cancel_start=cases;cancel_controls();
 printf("adapter_cases=%u; interrupt_controls=%u; wake_query_controls=%u; cancel_controls=%u; state_bytes=%zu; two_ordered_query_lifetimes_passed=true\n",cases-baseline,irqs,queries,cases-cancel_start,sizeof state);native_reject_controls();return 0;
}

static unsigned extra;
static void ready(unsigned completed){
 initialize();
 if(completed){
  assert(!prepare());native_restore_fixture();
  assert(!pn_cm_adapter_restore(&state,&power_bus));
  assert(!pn_cm_adapter_wake_query(&state,0x2000,3));
  assert(!pn_cm_adapter_resume_irqs(&state,&power_bus));
  assert(!pn_cm_adapter_wake_query(&state,0x2000,5));
 }
 assert(state.phase==1&&state.generation==completed&&state.completed==completed);
}
static void native_reject_controls(void){
 const int previous[]={0,-1,-2,-3,-4,-12,-13,-14};
 for(unsigned generation=0;generation<2;generation++){
  for(unsigned i=0;i<sizeof previous/sizeof previous[0];i++){
   ready(generation);state.last_error=previous[i];
   unsigned reads=bus_reads,writes_before=mmio_writes;
   assert(pn_cm_adapter_cancel(&state,PN_CM_ADAPTER_NATIVE_REJECT));
   assert(state.phase==6&&state.last_error==-14);
   assert(state.generation==generation&&state.completed==generation&&!state.borrowed.state);
   assert(!pn_cm_adapter_resume_irqs(&state,&power_bus)&&state.phase==7);
   assert(pn_cm_adapter_wake_query(&state,~0u,5)==1);
   assert(state.phase==1&&state.generation==generation&&state.completed==generation&&state.last_error==-14);
   assert(reads==bus_reads&&writes_before==mmio_writes);++extra;
  }
 }
 for(unsigned bad=0;bad<16;bad++){
  ready(0);
  switch(bad){
   case 0:state.identity_crc^=1;break;
   case 1:state.magic=0;break;
   case 2:state.borrowed.state=1;break;
   case 3:state.generation=1;break;
   case 4:state.completed=1;break;
   case 5:state.last_error=-5;break;
   case 6:state.last_error=-10;break;
   case 7:state.last_error=-11;break;
   case 8:state.last_error=-15;break;
   case 9:state.last_error=1;break;
   default:state.phase=bad-8;break;
  }
  struct pn_cm_power_state before=state;
  unsigned reads=bus_reads,writes_before=mmio_writes;
  assert(!pn_cm_adapter_cancel(&state,PN_CM_ADAPTER_NATIVE_REJECT));
  assert(!memcmp(&state,&before,sizeof state)&&reads==bus_reads&&writes_before==mmio_writes);++extra;
 }
 for(unsigned phase=3;phase<=5;phase+=2){
  ready(0);assert(pn_cm_adapter_cancel(&state,PN_CM_ADAPTER_NATIVE_REJECT));
  query_refused(0x2000,phase,PN_CM_ADAPTER_STATE);++extra;
 }
 ready(0);assert(pn_cm_adapter_cancel(&state,PN_CM_ADAPTER_NATIVE_REJECT));
 state.saved_crc^=1;resume_refused(PN_CM_ADAPTER_STATE,0);++extra;
 printf("early native-rejection API controls: %u passed (host fixtures only)\n",extra);
}

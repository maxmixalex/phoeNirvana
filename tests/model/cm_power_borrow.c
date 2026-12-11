#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pn_cm_power_borrow.h"
/* Include the actual production C so the bitwise header CRC can be checked
 * against an independently obtained native-ARM vector as well as used to
 * create modified save-table fixtures. */
#include "pn_cm_power_borrow.c"
#include "cm_native_header_vector.inc"
static unsigned char ram[32u<<20],sram[0x20000],fastboot[256],old_sram[0x20000];
static uint32_t clock_word;static unsigned writes,publishes,fail_write,fail_publish,corrupt_write,permanent_fail,cases;
static unsigned reads,fail_read;
static uint32_t read_addresses[32],read_sizes[32];
static const uint32_t starts[5]={0xa4004000,0xa4000000,0xa4001000,0xa40019f4,0xa4012eb0};
static const uint32_t sizes[5]={0x4000,0x100,0x9f4,0x101c,0x200};
static const uint32_t backups[5]={0x11900000,0x11910000,0x11920000,0x11930000,0x11940000};
static void word(unsigned char *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(v>>(8*i));}
static unsigned char *loc(uint32_t a,uint32_t n){
 if(a>=0x10000000u&&a<=0x12000000u&&n<=0x12000000u-a)return ram+a-0x10000000u;
 if(a>=0xa4000000u&&a<=0xa4020000u&&n<=0xa4020000u-a)return sram+a-0xa4000000u;
 if(a>=0x90030000u&&a<=0x90030100u&&n<=0x90030100u-a)return fastboot+a-0x90030000u;
 return NULL;
}
static int rd(void *c,uint32_t a,void *p,uint32_t n){(void)c;
 if(reads<32){read_addresses[reads]=a;read_sizes[reads]=n;}++reads;
 if(reads==fail_read)return 0;
 if(a==0x900b0000u&&n==4){word(p,clock_word);return 1;}
 unsigned char *q=loc(a,n);if(!q)return 0;memcpy(p,q,n);return 1;}
static int wr(void *c,uint32_t a,const void *p,uint32_t n){(void)c;++writes;
 assert(a>=PN_CM_POWER_WINDOW&&a+n<=PN_CM_POWER_WINDOW+PN_CM_POWER_WINDOW_BYTES);
 if(writes==fail_write||(permanent_fail&&writes>=permanent_fail))return 0;
 memcpy(loc(a,n),p,n);if(writes==corrupt_write)loc(a,n)[0]^=1;return 1;}
static int publish(void *c,uint32_t a,uint32_t n){(void)c;assert(a==PN_CM_POWER_WINDOW);
 assert(n==1004||n==PN_CM_POWER_WINDOW_BYTES);return ++publishes!=fail_publish;}
static struct pn_cm_power_memory memory={NULL,rd,wr,publish};
static struct pn_cm_power_preconditions pre;
static struct pn_cm_power_borrowed result;
static void republish(void){
 unsigned char *g=loc(PN_CM_SAVE_GLOBAL+0x10,256);word(g+40,0);word(g+40,crc32(g,256));memcpy(fastboot,g,256);
}
static void setup(void){
 memset(ram,0,sizeof ram);for(unsigned i=0;i<sizeof sram;i++)sram[i]=(unsigned char)(i^(i>>9));
 word(loc(0xa4004000,4),0xa4000c12);
 unsigned char *g=loc(PN_CM_SAVE_GLOBAL,0x300);word(g+0xac,5);
 for(unsigned i=0;i<5;i++){
  word(g+0xb0+i*12,starts[i]);word(g+0xb4+i*12,backups[i]);word(g+0xb8+i*12,sizes[i]);
  memcpy(loc(backups[i],sizes[i]),loc(starts[i],sizes[i]),sizes[i]);
 }
 word(g+0x10,0xb1a7e3b1);word(g+0x14,1);word(g+0x18,0x101072e4);word(g+0x1c,0xa4004000);
 word(g+0x20,0xa4000c12);word(g+0x24,0x161002);republish();clock_word=0x161002;
 memcpy(old_sram,sram,sizeof sram);writes=publishes=fail_write=fail_publish=corrupt_write=permanent_fail=0;
 reads=fail_read=0;memset(read_addresses,0,sizeof read_addresses);memset(read_sizes,0,sizeof read_sizes);
 pre=(struct pn_cm_power_preconditions){0x101,0xd3,0xa4004000,0,0x12c,0x110,32u<<20};
 result=(struct pn_cm_power_borrowed){0};
}
static void rejected(void){assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_GUARD);
 assert(!writes&&!publishes&&!result.state&&!memcmp(old_sram,sram,sizeof sram));++cases;}
int main(void){
 assert(crc32(native_header_crc_vector,256)==native_header_crc_expected);++cases;
 setup();assert(pn_cm_power_borrow(&memory,&pre,&result)==0&&result.state==1&&result.entry==0xa4001014&&result.bytes==1004);
 assert(!memcmp(sram+0x1000,pn_cm_power_leaf,1004));
 assert(!memcmp(sram,old_sram,0x1000)&&!memcmp(sram+0x13ec,old_sram+0x13ec,sizeof sram-0x13ec));++cases;
 for(unsigned mask=0;mask<3;mask++){setup();pre.cpsr=(pre.cpsr&~0xc0u)|(mask<<6);rejected();}
 setup();pre.asic=0x202;rejected();setup();pre.ttbr=0x1153c000;rejected();
 setup();pre.product=0x100;rejected();setup();pre.ram_bytes=64u<<20;rejected();
 setup();pre.dma_enabled=1;rejected();setup();pre.lcd_control=0x92d;rejected();
 setup();word(loc(PN_CM_SAVE_GLOBAL+0xac,4),4);republish();rejected();
 setup();word(loc(PN_CM_SAVE_GLOBAL+0xb4+24,4),backups[0]);republish();rejected();
 setup();loc(backups[2]+7,1)[0]^=1;rejected();
 setup();loc(0xa4004000,1)[0]^=1;memcpy(old_sram,sram,sizeof sram);rejected();
 setup();loc(backups[0],1)[0]^=1;rejected();
 setup();fastboot[0]^=1;rejected();setup();fastboot[40]^=1;rejected();
 setup();clock_word^=0x100;rejected();setup();loc(PN_CM_SAVE_GLOBAL+0x14,1)[0]^=1;rejected();
 setup();fail_write=17;assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_WRITE);
 assert(!result.state&&!memcmp(old_sram,sram,sizeof sram)&&publishes==1);++cases;
 setup();fail_publish=1;assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_PUBLISH);
 assert(!result.state&&!memcmp(old_sram,sram,sizeof sram)&&publishes==2);++cases;
 setup();corrupt_write=8;assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_WRITE);
 assert(!result.state&&!memcmp(old_sram,sram,sizeof sram));++cases;
 setup();permanent_fail=9;assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_ROLLBACK&&!result.state);++cases;
 /* Independent native read contract: count + five triplets, then these
  * exact seven 4-byte reads. Each injected failure must stop at its read. */
 const uint32_t header_reads[]={0x90030000,0x90030004,0x900b0000,0x90030008,0x9003000c,0x90030010,0x90030014};
 for(unsigned failed=0;failed<7;failed++){
  setup();fail_read=17+failed;
  assert(pn_cm_power_borrow(&memory,&pre,&result)==PN_CM_POWER_READ);
  assert(reads==fail_read&&!writes&&!publishes&&!result.state&&!memcmp(sram,old_sram,sizeof sram));
  for(unsigned i=0;i<=failed;i++)assert(read_addresses[16+i]==header_reads[i]&&read_sizes[16+i]==4);
  ++cases;
 }
 puts("{\"passed\":true,\"actual_production_borrow_C\":true,\"whole_power_backend_complete\":false}");
 printf("cases=%u\n",cases);return 0;
}

/* SPDX-License-Identifier: MIT
 * Fixed synthetic fixtures on a fresh read-only-input/COW model only.
 * Never a launcher, hardware installer, or production root-authority source. */
#include "resident31.h"
#include "../nest/pn_nest_rel31.h"
#include "../nest/pn_nest_stock31_protocol.h"
#define REQUEST ((struct pnr_request *)0x1153b000u)
#define PAYLOAD ((uint8_t *)0x11538000u)
#define REPORT ((volatile uint32_t *)0x110e0800u)
#define BOUNCE ((uint8_t *)0x110e2000u)
#define ORIGINAL_SECTOR ((uint8_t *)0x110e4000u)
#define AUTHORITY ((struct pnr_nest_authority *)PNR_NEST_AUTHORITY)
#define SERVICE ((struct pnr3_service *)PNR_FORMAT3_ADDRESS)
static void copy(void*a,const void*b,uint32_t n){uint8_t*x=a;const uint8_t*y=b;while(n--)*x++=*y++;}
static void zero(void*a,uint32_t n){uint8_t*x=a;while(n--)*x++=0;}
static void name(char*d,const char*s){while((*d++=*s++));}
static uint8_t pattern(uint32_t i){return (uint8_t)(i*31u);}
static int fail(uint32_t stage,int rc){REPORT[1]=3;REPORT[18]=stage;REPORT[19]=(uint32_t)rc;return 0;}
static int call(uint32_t op,int expected){
 struct pnr_request*r=REQUEST;zero(r,sizeof(*r));r->magic=PNR_MAGIC;r->version=1;r->epoch=83;r->op=op;r->sequence=++REPORT[4];
 r->count=(op==PNR_READ||op==PNR_WRITE)?1u:(op==PNR_NEST_READ||op==PNR_NEST_DESTINATION)?1324u:0u;
 r->payload=r->count?(uint32_t)(uintptr_t)PAYLOAD:0;r->status=-1;
 REPORT[2]=op;int rc=((int32_t(*)(struct pnr_request*))PNR_SERVICE_ENTRY)(r);REPORT[3]=(uint32_t)rc;
 if(rc!=expected||r->status!=expected||r->completed!=(!expected&&(op==PNR_READ||op==PNR_WRITE)?1u:0u))return fail(1,rc);
 return 1;
}
static struct pnns_request*destination(uint32_t op){
 struct pnns_request*q=(void*)PAYLOAD;zero(q,sizeof(*q));q->operation=op;q->sequence=++REPORT[16];return q;
}
static int send_destination(int expected){
 struct pnns_request*q=(void*)PAYLOAD;
 if(!call(PNR_NEST_DESTINATION,0))return 0;
 if(q->status!=expected||q->source_delete_allowed)return fail(2,q->status);
 return 1;
}
static int source_chunk(uint32_t offset){
 struct pnnest_rel31_request*q=(void*)PAYLOAD;zero(q,sizeof(*q));q->operation=PNNEST_REL31_READ;q->sequence=++REPORT[17];q->offset=offset;q->bytes=2301u-offset;if(q->bytes>1024)q->bytes=1024;q->expected_size=2301;name(q->path,"gateway-source-canary.txt");
 uint32_t expected=q->bytes;if(!call(PNR_NEST_READ,0))return 0;
 if(q->status||q->returned!=expected)return fail(3,q->status);
 for(uint32_t i=0;i<expected;i++)if(q->data[i]!=pattern(offset+i))return fail(4,(int)i);
 copy(BOUNCE,q->data,expected);return 1;
}
static int fixture(void){
 int32_t rc=((int32_t(*)(const char*))0x10396518u)("A:\\documents\\nest");
 if(rc&&rc!=-3025)return fail(10,rc);
 int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,"A:\\documents\\nest\\gateway-source-canary.txt",0x502,0x100);
 if(fd<0)return fail(11,fd);
 for(uint32_t off=0;off<2301;){uint32_t n=2301-off;if(n>1024)n=1024;for(uint32_t i=0;i<n;i++)BOUNCE[i]=pattern(off+i);
  rc=((int32_t(*)(int32_t,const void*,uint32_t))0x10395998u)(fd,BOUNCE,n);if(rc!=(int32_t)n)return fail(12,rc);off+=n;}
 rc=((int32_t(*)(int32_t))0x10396060u)(fd);if(rc)return fail(13,rc);
 rc=((int32_t(*)(int32_t))0x10396164u)(fd);if(rc)return fail(14,rc);return 1;
}
static int tree_readback(void){
 int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,"A:\\documents\\章节 甲\\第二节\\嵌套 笔记.tns",0,0x100);
 if(fd<0)return fail(30,fd);
 for(uint32_t off=0;off<2301;){uint32_t n=2301-off;if(n>1024)n=1024;
  int32_t r=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BOUNCE,n);if(r!=(int32_t)n)return fail(31,r);
  for(uint32_t i=0;i<n;i++)if(BOUNCE[i]!=pattern(off+i))return fail(32,(int)i);
  off+=n;REPORT[26]+=n;}
 int32_t r=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BOUNCE,1);if(r)return fail(33,r);
 r=((int32_t(*)(int32_t))0x10396164u)(fd);if(r)return fail(34,r);return 1;
}
void pnr_nest_physical_probe(void){
 zero((void*)REPORT,128);REPORT[0]=0x334e5250u;REPORT[1]=1;
 zero(AUTHORITY,sizeof(*AUTHORITY));AUTHORITY->version=PNR_NEST_AUTHORITY_VERSION;AUTHORITY->epoch=83;AUTHORITY->bytes=sizeof(*AUTHORITY);
 name(AUTHORITY->source_queue_native,"A:\\documents\\nest\\");name(AUTHORITY->destination_docs_native,"A:\\documents\\");AUTHORITY->magic=PNR_NEST_AUTHORITY_MAGIC;
 if(!call(PNR_INIT,0))return;
 REPORT[5]=(uint32_t)SERVICE->transaction.last_txid;REPORT[6]=(uint32_t)(SERVICE->transaction.last_txid>>32);
 if(!fixture())return;
 if(!call(PNR_READ,0))return;
 copy(ORIGINAL_SECTOR,PAYLOAD,2048);
 struct pnnest_rel31_request*in=(void*)PAYLOAD;zero(in,sizeof(*in));in->operation=PNNEST_REL31_LIST;in->sequence=++REPORT[17];
 if(!call(PNR_NEST_READ,0)||in->status){fail(15,in->status);return;}REPORT[7]++;
 struct pnns_request*q=destination(PNNS_BEGIN);q->total=2301;name(q->name,"中文 Notes 1.tns");if(!send_destination(0))return;
 for(uint32_t op=PNR_WRITE;op<=PNR_SHUTDOWN;op++){if(!call(op,PNNEST_BUSY))return;
 REPORT[8]++;}
 if(!call(PNR_READ,0))return;
 for(uint32_t i=0;i<2048;i++)if(PAYLOAD[i]!=ORIGINAL_SECTOR[i]){fail(16,(int)i);return;}
 REPORT[9]++;
 for(uint32_t off=0;off<2301;){uint32_t n=2301-off;if(n>1024)n=1024;if(!source_chunk(off))return;q=destination(PNNS_WRITE);q->offset=off;q->bytes=n;copy(q->data,BOUNCE,n);if(!send_destination(0))return;off+=n;REPORT[10]+=n;}
 for(uint32_t i=0;i<3;i++){q=destination(PNNS_VERIFY);if(!send_destination(0))return;}
 if(q->state!=PNNS_SEALED){fail(17,(int)q->state);return;}
 q=destination(PNNS_PUBLISH);if(!send_destination(0))return;
 for(uint32_t i=0;i<3;i++){q=destination(PNNS_VERIFY);if(!send_destination(i==2?PNNEST_PENDING_DURABILITY:0))return;}
 if(q->state!=PNNS_COMPLETE||q->verified!=2301){fail(18,(int)q->state);return;}REPORT[11]=q->verified;
 for(uint32_t off=0;off<2301;off+=1024){if(!source_chunk(off))return;
 REPORT[12]+=2301-off>1024?1024:2301-off;}
 q=destination(PNNS_BEGIN);name(q->name,"中文 NOTES 1.TNS");if(!send_destination(PNNEST_CONFLICT))return;
 REPORT[13]++;
 q=destination(PNNS_TREE_BEGIN);q->total=2;q->offset=2301;q->bytes=1;name(q->name,"章节 甲");if(!send_destination(0))return;
 q=destination(PNNS_TREE_MKDIR);name(q->name,"第二节");if(!send_destination(0))return;
 for(uint32_t op=PNR_WRITE;op<=PNR_SHUTDOWN;op++){if(!call(op,PNNEST_BUSY))return;REPORT[21]++;}
 if(!call(PNR_READ,0))return;
 for(uint32_t i=0;i<2048;i++)if(PAYLOAD[i]!=ORIGINAL_SECTOR[i]){fail(35,(int)i);return;}
 REPORT[22]++;
 q=destination(PNNS_BEGIN);q->total=2301;name(q->name,"第二节/嵌套 笔记.tns");if(!send_destination(0))return;
 for(uint32_t off=0;off<2301;){uint32_t n=2301-off;if(n>1024)n=1024;if(!source_chunk(off))return;q=destination(PNNS_WRITE);q->offset=off;q->bytes=n;copy(q->data,BOUNCE,n);if(!send_destination(0))return;off+=n;REPORT[23]+=n;}
 for(uint32_t i=0;i<3;i++){q=destination(PNNS_VERIFY);if(!send_destination(0))return;}
 q=destination(PNNS_PUBLISH);if(!send_destination(0))return;
 for(uint32_t i=0;i<3;i++){q=destination(PNNS_VERIFY);if(!send_destination(i==2?PNNEST_PENDING_DURABILITY:0))return;}
 if(!call(PNR_SYNC,PNNEST_BUSY))return;
 REPORT[21]++;
 q=destination(PNNS_TREE_PUBLISH);if(!send_destination(PNNEST_PENDING_DURABILITY))return;
 REPORT[20]++;if(!tree_readback())return;
 q=destination(PNNS_TREE_BEGIN);q->total=2;q->offset=2301;q->bytes=1;name(q->name,"章节 甲");if(!send_destination(PNNEST_CONFLICT))return;
 REPORT[24]++;
 q=destination(PNNS_TREE_BEGIN);q->total=1;name(q->name,"cancelled tree");if(!send_destination(0))return;
 q=destination(PNNS_TREE_PUBLISH);if(!send_destination(PNNEST_INVALID))return;
 q=destination(PNNS_TREE_CANCEL);if(!send_destination(PNNEST_CANCELLED))return;
 REPORT[25]++;
 if(!call(PNR_READ,0))return;
 for(uint32_t i=0;i<2048;i++)if(PAYLOAD[i]!=ORIGINAL_SECTOR[i]){fail(19,(int)i);return;}
 if(SERVICE->transaction.last_txid!=((uint64_t)REPORT[5]|(uint64_t)REPORT[6]<<32)){fail(20,-1);return;}
 if(!call(PNR_SHUTDOWN,0))return;
 REPORT[14]=SERVICE->state;REPORT[1]=2;
}

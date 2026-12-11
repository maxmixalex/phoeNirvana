/* SPDX-License-Identifier: MIT
 * Original ARM/REL journal diagnostic. Synthetic ordinary files on an isolated
 * model child; not a guest UI transfer or a physical-device qualification. */
#include <stdint.h>
#include "resident31.h"
#include "resident_physical31.h"
#include "../nest/pn_nest_commit31.h"
#include "../nest/pn_nest_journal31.h"
#if PNR_RESIDENT_JOURNAL
/* Preserve each compiled production function's real ARM/Thumb bit. The
 * separate caller owns only the diagnostic objects and original REL API. */
#define pnnj31_bind ((__typeof__(&pnnj31_bind))(uintptr_t)PNR_JOURNAL_BIND)
#define pnnj31_begin ((__typeof__(&pnnj31_begin))(uintptr_t)PNR_JOURNAL_BEGIN)
#define pnnj31_phase ((__typeof__(&pnnj31_phase))(uintptr_t)PNR_JOURNAL_PHASE)
#define pnnj31_adopt ((__typeof__(&pnnj31_adopt))(uintptr_t)PNR_JOURNAL_ADOPT)
#define pnnj31_finish ((__typeof__(&pnnj31_finish))(uintptr_t)PNR_JOURNAL_FINISH)
#if PNR_COMPLETED_RECOVER
#define pnnj31_inspect_completed ((__typeof__(&pnnj31_inspect_completed))(uintptr_t)PNR_JOURNAL_INSPECT_COMPLETED)
#endif
#endif
#if PNR_RESIDENT_COMMIT
#define pnnest_commit31_file ((__typeof__(&pnnest_commit31_file))(uintptr_t)PNR_COMMIT_FILE)
#define pnnest_commit31_volume ((__typeof__(&pnnest_commit31_volume))(uintptr_t)PNR_COMMIT_VOLUME)
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
#define BUFFER ((uint8_t *)0x110e2000u)
#define REPORT ((volatile uint32_t *)0x110e0600u)
struct pnnest_commit31_receipt pnr_nest_publish_receipt;
struct pnnj31 pnr_nest_journal_probe;
static int32_t anchor,barrier_writer;
static uint32_t finish_calls;
__attribute__((used,noinline)) void pnr_nest_cleanup_cut(void){__asm__ volatile("":::"memory");}
static const char queue[]="A:\\documents\\nest";
static const char stage[]="A:\\documents\\nest\\.pnnest-journal-stage";
static const char target[]="A:\\documents\\nest\\publication proof";
static const char temporary[]="A:\\documents\\nest\\.pnnest-journal-stage\\published.bin";
static const char published[]="A:\\documents\\nest\\publication proof\\published.bin";
static const char source[]="A:\\documents\\.pnnest-journal-source";
static const uint8_t uuid[16]={0x51,0x72,0x23,0x94},stamp[16]={83,7,2};
#if PNR_NEST_RECOVER
static const uint8_t recovery_stamp[16]={83,9,3};
#endif
static const uint8_t hash[32]={0x43,0x25,0x8e,0xac,0x06,0x67,0xe9,0x52,0xf8,0x2e,0x05,0x75,0x5b,0xbe,0x75,0x5a,0x2c,0x6d,0x28,0xc8,0x8b,0x2f,0xb5,0xfb,0xe8,0x6f,0x10,0x34,0xcb,0xea,0x67,0x76};
static uint8_t value(uint32_t i){return (uint8_t)((i*73u+0x31u)^(i>>3));}
static int32_t lease(void*o,uint32_t epoch){(void)o;return epoch!=83||pnr_stats.fault||pnr_physical31_stats.state!=1||FN(int32_t(*)(void),0x1039a38cu)();}
static int journal_lease(void*o,uint32_t epoch){return (int)lease(o,epoch);}
static int32_t failed(uint32_t stage_id,int32_t rc){REPORT[0]=3;REPORT[1]=stage_id;REPORT[2]=(uint32_t)rc;return -1;}
static int commit(void*o,int32_t fd){
 (void)o;for(uint32_t i=0;i<sizeof(pnr_nest_publish_receipt)/4;i++)((uint32_t*)&pnr_nest_publish_receipt)[i]=0;
 return pnnest_commit31_file(&pnr_nest_publish_receipt,fd,anchor,83,lease,0);
}
static int finish_barrier(void*o){
 /* Production final cleanup uses the genuinely written container descriptor
  * plus an independently opened readonly descriptor of that same file. */
 int32_t old=anchor;
 anchor=FN(int32_t(*)(uint32_t,const char*,uint32_t,uint32_t),0x10395630u)
     (0,"A:\\documents\\.pnnest-journal-anchor",0,0x100);
 if(anchor<0)return PNNEST_IO;
 int rc;
#if PNR_NEST_VOLUME_BARRIER
 (void)o;for(uint32_t i=0;i<sizeof(pnr_nest_publish_receipt)/4;i++)((uint32_t*)&pnr_nest_publish_receipt)[i]=0;
 rc=pnnest_commit31_volume(&pnr_nest_publish_receipt,barrier_writer,anchor,83,lease,0);
#else
 rc=commit(o,barrier_writer);
#endif
 if(rc)return rc;
 rc=FN(int32_t(*)(int32_t),0x10396164u)(anchor);anchor=old;
 if(!rc){++finish_calls;
#if PNR_CLEANUP_CUT
  if(finish_calls==2)pnr_nest_cleanup_cut();
#endif
 }
 return rc;
}
static const struct pnns_api api={
 .open=(int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u,
 .read=(int32_t(*)(int32_t,void*,uint32_t))0x1039577cu,
 .write=(int32_t(*)(int32_t,const void*,uint32_t))0x10395998u,
 .seek=(int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u,
 .close=(int32_t(*)(int32_t))0x10396164u,
 .attributes=(int32_t(*)(uint8_t*,const char*))0x10396fa8u,
 .unlink=(int32_t(*)(const char*))0x10396968u
};
static int32_t read_exact(int32_t fd){
 for(uint32_t i=0;i<2;i++)if(api.read(fd,BUFFER+i*4096,4096)!=4096)return -1;
 for(uint32_t i=0;i<8192;i++)if(BUFFER[i]!=value(i))return -2;
 uint8_t extra;return api.read(fd,&extra,1)?-3:0;
}
__attribute__((used,noinline)) void pnr_nest_publication_done(void){__asm__ volatile("":::"memory");}
int32_t pnr_physical_file_probe(void){
 for(uint32_t i=0;i<16;i++)REPORT[i]=0;
 anchor=barrier_writer=-1;
 REPORT[0]=1;int32_t rc,fd;uint8_t attr=0;
#if PNR_STAGE == 12
 anchor=api.open(0,"A:\\documents\\themes.csv",0,0x100);if(anchor<0)return failed(1,anchor);
 barrier_writer=api.open(0,"A:\\documents\\.pnnest-journal-anchor",PNR_NEST_READONLY_ANCHOR?0:PNR_NEST_RECOVER?2:0x502,0x100);
 if(barrier_writer<0)return failed(2,barrier_writer);
#if !PNR_NEST_READONLY_ANCHOR
 const uint8_t marker=0x91;if(api.write(barrier_writer,&marker,1)!=1)return failed(3,-1);
#endif
#if !PNR_NEST_RECOVER
 rc=api.attributes(&attr,queue);
 if(rc==-3024)rc=FN(int32_t(*)(const char*),0x10396518u)(queue);
 else if(!rc&&!(attr&16))rc=-1;
 if(rc)return failed(4,rc);
 fd=api.open(0,source,0x502,0x100);if(fd<0)return failed(5,fd);
 for(uint32_t i=0;i<8192;i++)BUFFER[i]=value(i);
 for(uint32_t i=0;i<2;i++)if(api.write(fd,BUFFER+i*4096,4096)!=4096)return failed(6,-1);
 if(api.close(fd))return failed(7,-1);
#endif
#endif
 rc=pnnj31_bind(&pnr_nest_journal_probe,&api,"A:\\documents\\nest\\",uuid,83,journal_lease,commit,finish_barrier,0);
 if(rc)return failed(8,rc);
#if PNR_COMPLETED_RECOVER && PNR_STAGE == 12
 rc=pnnj31_inspect_completed(&pnr_nest_journal_probe,"publication proof",2,2);
#else
 rc=pnnj31_begin(&pnr_nest_journal_probe,"publication proof",2,2,8192,2,PNR_STAGE==12&&!PNR_NEST_RECOVER?7:0,stamp);
#endif
#if PNR_STAGE == 12 && !PNR_NEST_RECOVER
 if(rc)return failed(9,rc);
 rc=FN(int32_t(*)(const char*),0x10396518u)(stage);if(rc)return failed(10,rc);
 int32_t source_fd=api.open(0,source,0,0x100);if(source_fd<0)return failed(11,source_fd);
 rc=read_exact(source_fd);if(rc)return failed(12,rc);
 if(api.close(source_fd))return failed(13,-1);
 fd=api.open(0,temporary,0x502,0x100);if(fd<0)return failed(14,fd);
 for(uint32_t i=0;i<2;i++)if(api.write(fd,BUFFER+i*4096,4096)!=4096)return failed(15,-1);
 if(api.seek(fd,0,0))return failed(16,-1);
 rc=read_exact(fd);if(rc)return failed(17,rc);
 rc=pnnj31_phase(&pnr_nest_journal_probe,2,hash);if(rc)return failed(18,rc);
 if(api.close(fd))return failed(19,-1);
 rc=FN(int32_t(*)(const char*,const char*),0x103963dcu)(stage,target);if(rc)return failed(20,rc);
#else
 if(PNR_NEST_CLEANUP&&PNR_STAGE!=12){if(rc||pnr_nest_journal_probe.phase)return failed(30,rc);}
 else if(rc!=PNNEST_PENDING_DURABILITY||pnr_nest_journal_probe.phase!=(PNR_COMPLETED_RECOVER?4:3)||pnr_nest_journal_probe.active)return failed(31,rc);
 rc=api.attributes(&attr,stage);if(rc!=-3024)return failed(32,rc);
 rc=api.attributes(&attr,target);if(rc||!(attr&16))return failed(33,rc);
 rc=api.attributes(&attr,source);if((PNR_NEST_CLEANUP&&PNR_STAGE!=12)||PNR_COMPLETED_RECOVER?rc!=-3024:rc!=0)return failed(34,rc);
#endif
 fd=api.open(0,published,0,0x100);if(fd<0)return failed(21,fd);
 rc=read_exact(fd);if(rc)return failed(22,rc);
#if PNR_STAGE == 12
#if PNR_NEST_RECOVER
 /* This diagnostic invocation is a NEW explicit component action, not a
  * claimed UI consent. It starts from a fresh REL mount and never derives
  * authority from the old phase3/name/hash. Both current objects remain open
  * during their complete comparison and the new authorization commit. */
 REPORT[14]=pnr_nest_journal_probe.active;REPORT[15]=pnr_nest_journal_probe.phase;
#if !PNR_COMPLETED_RECOVER
 int32_t source_fd=api.open(0,source,0,0x100);if(source_fd<0)return failed(36,source_fd);
 rc=read_exact(source_fd);if(rc)return failed(37,rc);
 if(lease(0,83)||api.seek(fd,0,1)!=8192||api.seek(source_fd,0,1)!=8192)return failed(38,-1);
#else
 if(!pnr_nest_journal_probe.cleanup_only||lease(0,83)||api.seek(fd,0,1)!=8192)return failed(38,-1);
#endif
#if PNR_NEST_READONLY_ANCHOR
 /* This fresh mount has NOT written the container/anchor. Demonstrate the
  * existing public file-flush rejection before any new authorization/delete,
  * or the separate exact same-volume barrier in the positive variant. */
 rc=finish_barrier(0);if(rc)return failed(43,rc);
#endif
 rc=pnnj31_adopt(&pnr_nest_journal_probe,hash,recovery_stamp);if(rc)return failed(39,rc);
 REPORT[13]=pnr_nest_journal_probe.authorization_mask;
 if(!pnr_nest_journal_probe.active||lease(0,83))return failed(40,-1);
#if !PNR_RECOVER_CUT && !PNR_COMPLETED_RECOVER
 if(api.close(source_fd))return failed(41,-1);
#endif
#else
 rc=pnnj31_phase(&pnr_nest_journal_probe,3,hash);if(rc)return failed(23,rc);
#endif
#if PNR_NEST_CLEANUP && !PNR_RECOVER_CUT
#if !PNR_COMPLETED_RECOVER
 rc=api.unlink(source);if(rc)return failed(24,rc);
 rc=api.attributes(&attr,source);if(rc!=-3024)return failed(25,rc);
 rc=pnnj31_phase(&pnr_nest_journal_probe,4,hash);if(rc)return failed(26,rc);
#endif
 rc=pnnj31_finish(&pnr_nest_journal_probe);if(rc)return failed(27,rc);
#endif
 REPORT[4]=pnr_nest_publish_receipt.controller;REPORT[5]=pnr_nest_publish_receipt.nand;
#else
 if(api.close(fd))return failed(35,-1);
#if PNR_NEST_RECOVER
 /* A complete recovery cleanup must remove its own authorization too;
  * absence of the four base records alone cannot establish that. */
 uint32_t n=0;while(pnr_nest_journal_probe.base[n])n++;
 for(uint32_t i=0;i<16;i++){
  for(uint32_t j=0;j<n;j++)pnr_nest_journal_probe.path[j]=pnr_nest_journal_probe.base[j];
  char*p=pnr_nest_journal_probe.path+n;p[0]=(char)('a'+i);p[1]='.';p[2]='j';p[3]='r';p[4]='n';p[5]=0;
  rc=api.attributes(&attr,pnr_nest_journal_probe.path);if(rc!=-3024)return failed(42,rc);
 }
 REPORT[13]=16;
#endif
#endif
 REPORT[8]=pnr_nest_journal_probe.phase;REPORT[9]=pnr_nest_journal_probe.active;
 REPORT[10]=pnr_nest_journal_probe.opened;REPORT[11]=pnr_nest_journal_probe.closed;
 REPORT[12]=pnr_nest_journal_probe.removed;
 REPORT[3]=8192;REPORT[0]=2;pnr_nest_publication_done();return 0;
}

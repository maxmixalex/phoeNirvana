/* SPDX-License-Identifier: MIT
 * Isolated original-REL publication/completion diagnostic. No source removal,
 * host transport, original input mutation or whole-OS qualification. */
#include <stdint.h>
#include "resident31.h"
#include "resident_physical31.h"
#include "../nest/pn_nest_commit31.h"
#define FN(type,address) ((type)(uintptr_t)(address))
#define BUFFER ((uint8_t *)0x110e2000u)
#define REPORT ((volatile uint32_t *)0x110e0600u)
struct pnnest_commit31_receipt pnr_nest_publish_receipt;
static const char stage[]="A:\\.pnnest-commit-stage";
static const char target[]="A:\\nest-commit-proof";
static const char temporary[]="A:\\.pnnest-commit-stage\\published.bin";
static const char published[]="A:\\nest-commit-proof\\published.bin";
static const char journal[]="A:\\.pnnest-commit-published";
static uint8_t record[128],observed[128];
static uint8_t value(uint32_t i){return (uint8_t)((i*73u+0x31u)^(i>>3));}
static void journal_record(void){
    /* Diagnostic immutable phase record. This is deliberately not a claim
     * that the native adapter implements portable persistent object IDs. */
    for(uint32_t i=0;i<sizeof(record);i++)record[i]=(uint8_t)(0x59u+i*31u);
    record[0]='N';record[1]='C';record[2]='P';record[3]='1';record[4]=3;
}
static int32_t failed(uint32_t stage_id,int32_t rc){REPORT[0]=3;REPORT[1]=stage_id;REPORT[2]=(uint32_t)rc;return -1;}
static int32_t lease(void *owner,uint32_t epoch){
    (void)owner;
    return epoch!=83u||pnr_stats.fault||pnr_physical31_stats.state!=1u||
        FN(int32_t (*)(void),0x1039a38cu)();
}
__attribute__((used,noinline)) void pnr_nest_publication_done(void){__asm__ volatile("":::"memory");}
int32_t pnr_physical_file_probe(void) {
    for(uint32_t i=0;i<16;i++)REPORT[i]=0;
    journal_record();
    REPORT[0]=1;int32_t rc,fd;
#if PNR_STAGE == 12
    int32_t anchor=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)
        (0,"A:\\documents\\themes.csv",0,0x100);
    if(anchor<0)return failed(1,anchor);
    REPORT[7]=(uint32_t)anchor;
    rc=FN(int32_t (*)(const char *),0x10396518u)(stage);if(rc)return failed(2,rc);
    fd=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)(0,temporary,0x502,0x100);
    if(fd<0)return failed(3,fd);
    for(uint32_t i=0;i<8192;i++)BUFFER[i]=value(i);
    for(uint32_t i=0;i<2;i++) {
        rc=FN(int32_t (*)(int32_t,const void *,uint32_t),0x10395998u)(fd,BUFFER+4096*i,4096);
        if(rc!=4096)return failed(4,rc);
    }
    rc=FN(int32_t (*)(int32_t),0x10396164u)(fd);if(rc)return failed(5,rc);
    rc=FN(int32_t (*)(const char *,const char *),0x103963dcu)(stage,target);if(rc)return failed(6,rc);
    fd=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)(0,published,2,0x100);
#else
    uint8_t attr=0;
    rc=FN(int32_t (*)(uint8_t *,const char *),0x10396fa8u)(&attr,stage);
    if(rc!=-3024)return failed(20,rc);
    rc=FN(int32_t (*)(uint8_t *,const char *),0x10396fa8u)(&attr,target);
    if(rc||!(attr&16u))return failed(21,rc);
    fd=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)(0,published,0,0x100);
#endif
    if(fd<0)return failed(7,fd);
    REPORT[6]=(uint32_t)fd;
    for(uint32_t i=0;i<2;i++) {
        rc=FN(int32_t (*)(int32_t,void *,uint32_t),0x1039577cu)(fd,BUFFER+4096*i,4096);
        if(rc!=4096)return failed(8,rc);
    }
    for(uint32_t i=0;i<8192;i++)if(BUFFER[i]!=value(i))return failed(9,(int32_t)i);
    uint8_t extra;
    rc=FN(int32_t (*)(int32_t,void *,uint32_t),0x1039577cu)(fd,&extra,1);
    if(rc)return failed(10,rc);
#if PNR_STAGE == 12
    int32_t journal_fd=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)
        (0,journal,0x502,0x100);
    if(journal_fd<0)return failed(23,journal_fd);
    REPORT[8]=(uint32_t)journal_fd;
    rc=FN(int32_t (*)(int32_t,const void *,uint32_t),0x10395998u)(journal_fd,record,sizeof(record));
    if(rc!=sizeof(record))return failed(24,rc);
    /* The independent reader must not convert the retained writer's actual
     * write state into a caller-supplied permission flag. */
    int32_t journal_read=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)
        (0,journal,0,0x100);
    if(journal_read<0)return failed(25,journal_read);
    REPORT[9]=(uint32_t)journal_read;
#else
    int32_t journal_read=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t),0x10395630u)
        (0,journal,0,0x100);
    if(journal_read<0)return failed(25,journal_read);
#endif
    rc=FN(int32_t (*)(int32_t,void *,uint32_t),0x1039577cu)(journal_read,observed,sizeof(observed));
    if(rc!=sizeof(observed))return failed(26,rc);
    for(uint32_t i=0;i<sizeof(record);i++)if(record[i]!=observed[i])return failed(27,(int32_t)i);
    rc=FN(int32_t (*)(int32_t,void *,uint32_t),0x1039577cu)(journal_read,&extra,1);
    if(rc)return failed(28,rc);
#if PNR_STAGE == 12
    rc=pnnest_commit31_file(&pnr_nest_publish_receipt,journal_fd,anchor,83,lease,0);
    if(rc)return failed(11,rc);
    REPORT[4]=pnr_nest_publish_receipt.controller;REPORT[5]=pnr_nest_publish_receipt.nand;
    /* The published file, journal writer/reader and anchor stay OPEN. The
     * exact barrier above must persist prior directory rename and both file
     * contents. No later close/unmount supplies missing persistence. */
#else
    rc=FN(int32_t (*)(int32_t),0x10396164u)(journal_read);if(rc)return failed(29,rc);
    rc=FN(int32_t (*)(int32_t),0x10396164u)(fd);if(rc)return failed(22,rc);
#endif
    REPORT[3]=8192;REPORT[0]=2;pnr_nest_publication_done();return 0;
}

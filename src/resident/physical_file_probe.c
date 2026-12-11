/* Separate bounded diagnostic, never linked into the resident service. */
#include <stdint.h>
#include "resident_physical31.h"
#define BUFFER ((uint8_t *)0x110e2000u)
#define REPORT ((volatile uint32_t *)0x110e0600u)
static const char path[]="A:\\si34-physical-canary.bin";
static uint8_t pattern(uint32_t i) {return (uint8_t)((i*73u+0x31u)^(i>>3));}
static int32_t failed(uint32_t stage,int32_t result) {
    REPORT[0]=3;REPORT[1]=stage;REPORT[2]=(uint32_t)result;return -1;
}
static int32_t readback(void) {
    int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,path,0,0x100);
    if(fd<0)return failed(10,fd);
    int32_t rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,2);
    if(rc!=8192)return failed(11,rc);
    rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,0);
    if(rc)return failed(12,rc);
    for(uint32_t i=0;i<8192;i++)BUFFER[i]=0;
    rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,8192);
    if(rc!=8192)return failed(13,rc);
    for(uint32_t i=0;i<8192;i++)if(BUFFER[i]!=pattern(i))return failed(14,(int32_t)i);
    uint8_t byte;
    rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,&byte,1);
    if(rc)return failed(15,rc);
    rc=((int32_t(*)(int32_t))0x10396164u)(fd);
    if(rc)return failed(16,rc);
    REPORT[0]=2;REPORT[3]=8192;return 0;
}
int32_t pnr_physical_file_probe(void) {
    REPORT[0]=1;REPORT[1]=REPORT[2]=REPORT[3]=0;
#if PNR_STAGE == 8 || PNR_STAGE == 10 || PNR_STAGE == 11
    /* New file on the pinned child; caller verifies absent pre-inventory. */
    int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,path,0x102,0x100);
    if(fd<0)return failed(1,fd);
    for(uint32_t i=0;i<8192;i++)BUFFER[i]=pattern(i);
    for(uint32_t i=0;i<2;i++) {
        int32_t rc=((int32_t(*)(int32_t,const void*,uint32_t))0x10395998u)(fd,BUFFER+4096*i,4096);
        if(rc!=4096)return failed(2,rc);
    }
    int32_t rc=((int32_t(*)(int32_t))0x10396164u)(fd);
    if(rc)return failed(3,rc);
    rc=((int32_t(*)(uint32_t))0x10395004u)(0);
    if(rc)return failed(4,rc);
#if PNR_STAGE == 10
    /* Paired control exports immediately after original REL unmount. No VBF
     * destroy/remount, controller check or same-instance read is performed. */
    REPORT[0]=2;REPORT[3]=8192;return 0;
#else
#if PNR_STAGE == 11
    rc=pnr_physical31_complete(0);
#else
    rc=pnr_physical31_rebuild(0);
#endif
    if(rc)return failed(5,rc);
    rc=((int32_t(*)(uint32_t,uint32_t))0x10394f60u)(0,0);
    if(rc)return failed(6,rc);
#endif
#endif
    return readback();
}

/* Separate model diagnostic. The descriptor and REL mount remain open at
 * export; no service commit contract is weakened by this experiment. */
#include <stdint.h>
#include "resident_physical31.h"
#define BUFFER ((uint8_t *)0x110e2000u)
#define REPORT ((volatile uint32_t *)0x110e0600u)
static const char path[]="A:\\si34-physical-canary.bin";
static int32_t failed(uint32_t stage,int32_t result)
{ REPORT[0]=3;REPORT[1]=stage;REPORT[2]=(uint32_t)result;return -1; }
int32_t pnr_physical_file_probe(void)
{
    for(uint32_t i=0;i<16;i++)REPORT[i]=0;
    REPORT[0]=1;
    int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,path,0x102,0x100);
    if(fd<0)return failed(1,fd);
    REPORT[6]=(uint32_t)fd;
    for(uint32_t i=0;i<8192;i++)BUFFER[i]=(uint8_t)((i*73u+0x31u)^(i>>3));
    for(uint32_t i=0;i<2;i++) {
        int32_t rc=((int32_t(*)(int32_t,const void*,uint32_t))0x10395998u)(fd,BUFFER+4096*i,4096);
        if(rc!=4096)return failed(2,rc);
    }
    int32_t rc;
#if PNR_QUALIFIED_FLUSH
    rc=pnr_physical31_flush_file(fd);
#else
    rc=((int32_t(*)(int32_t))0x10396060u)(fd);
#endif
    if(rc)return failed(3,rc);
    /* Deliberately separate from pnr_physical31_complete(), whose current
     * production contract requires close+unmount. This diagnostic directly
     * observes the same bounded original NTM sample after public file flush. */
    const uint32_t *interface=(const uint32_t *)0x10b22d38u;
    if(interface[0]!=0x8fff1000u || interface[1]!=0x81000000u ||
       (interface[2]&65535u)!=1u)return failed(4,-1);
    REPORT[4]=*(volatile const uint32_t *)0x8fff1000u;
    if(!(REPORT[4]&0x20u))return failed(5,-1);
    uint32_t status=0;
    ((void(*)(const void*,uint32_t*))0x10388ec4u)(interface,&status);
    REPORT[5]=status;
    if((status&0xc1u)!=0x40u)return failed(6,(int32_t)status);
    REPORT[3]=8192;REPORT[0]=2;return 0;
}

/* Ordinary PRG querying existing original CX objects; no create/destroy/write. */
#include <stdint.h>
#include "resident_stock31_platform.h"
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void*,const void*,const char**);
static void wide(uint16_t *out,const char *in,uint32_t cap)
{ uint32_t i=0;while(in[i]&&i+1<cap){out[i]=(uint8_t)in[i];i++;}out[i]=0; }
static void hex(char *p,uint32_t v)
{ static const char d[]="0123456789abcdef";for(uint32_t i=0;i<8;i++)p[i]=d[(v>>(28-4*i))&15]; }
static int object(uint32_t at,uint32_t bytes)
{ return !(at&3) && at>=0x10000000u && at<=0x14000000u-bytes; }
int pn_main(int argc,char **argv)
{
    (void)argc;(void)argv;
    volatile uint32_t report[16]={0};uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if((cpsr&31)!=19 || PNR_STOCK31_SELECTION!=0x102f0a10u ||
       *(volatile const uint32_t*)0x10000020!=PNR_STOCK31_SELECTION)return 1;
    report[0]=0x4358504d;report[1]=1;report[2]=1;
    uint32_t fim=*(const uint32_t*)PNR31_FIM_SLOT,fml=*(const uint32_t*)PNR31_FML_SLOT;
    uint32_t vbf=*(const uint32_t*)PNR31_VBF_SLOT,status=0;
    report[10]=PNR31_VBF_SLOT;report[11]=vbf;report[12]=fim;report[13]=fml;
    if(!object(fim,0x48) || !object(fml,0x28) || !object(vbf,0xa4c)){status=2;goto done;}
    if(*(const uint32_t*)(fim+8)!=PNR31_FIM_CALLBACK ||
       *(const uint32_t*)PNR31_FML_CURRENT_SLOT!=fml){status=3;goto done;}
    const uint32_t *ntm=(const uint32_t*)PNR31_NTM_INTERFACE;
    if(ntm[0]!=PNR31_CONTROLLER || ntm[1]!=PNR31_APERTURE || ntm[2]!=1){status=4;goto done;}
    report[14]=1;
    uint32_t handle=*(const uint32_t*)fml;
    if(!object(handle,4)){status=5;goto done;}
    uint32_t disk=*(const uint32_t*)handle;
    if(!object(disk,0x98) || *(const uint32_t*)(disk+8)!=fml ||
       *(const uint32_t*)(disk+12)!=PNR31_VBF_SLOT){status=6;goto done;}
    report[9]=*(const uint32_t*)(disk+0x44);
    report[4]=((uint32_t(*)(uint32_t))PNR31_CAPACITY)(PNR31_VBF_SLOT);
    if(!report[4] || (report[4]&2047)){status=7;goto done;}
    uint32_t info[5]={0},geometry[5]={0};
    report[5]=(uint32_t)((int32_t(*)(uint32_t,void*))PNR31_DISK_INFO)(PNR31_VBF_SLOT,info);
    report[6]=*(const uint16_t*)((const uint8_t*)info+12);
    if(report[5] || report[6]!=2048){status=8;goto done;}
    report[7]=((uint32_t(*)(void*,uint32_t))PNR31_GEOMETRY)(geometry,report[4]>>11);
    report[8]=geometry[4];
    if(report[7]!=1 || !report[8] || report[8]!=report[9] || report[8]>report[4]/2048){status=9;goto done;}
done:
    report[3]=status;report[2]=2;report[15]=1;
    uint16_t title[24],body[90];const char *dlg[]={"DLG",0};
    char text[]="Capacity=00000000 Sectors=00000000\nStatus=00000000; close to return.";
    hex(text+9,report[4]);hex(text+26,report[8]);hex(text+42,status);
    wide(title,"CX native geometry",24);wide(body,text,90);
    int mask=pn_control_irqs(0);pn_show_dialog(0,title,body,dlg);pn_control_irqs(mask);
    return (int)status;
}

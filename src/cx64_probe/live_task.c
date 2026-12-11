/* Ordinary read-only validation of the same live guard used before handoff. */
#include <stdint.h>
#include "pn_live_vfs.h"
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void*,const void*,const char**);
static void wide(uint16_t *out,const char *in,uint32_t cap)
{ uint32_t i=0;while(in[i]&&i+1<cap){out[i]=(uint8_t)in[i];i++;}out[i]=0; }
static void hex(char *p,uint32_t v)
{ static const char d[]="0123456789abcdef";for(uint32_t i=0;i<8;i++)p[i]=d[(v>>(28-4*i))&15]; }
int pn_main(int argc,char **argv)
{
    (void)argc;(void)argv;
    volatile uint32_t report[32]={0};struct pnl_live_context context={0};
    if(*(volatile const uint32_t*)0x10000020!=0x102f0a10u)return 1;
    report[0]=0x43584c56;report[1]=1;report[2]=1;
    pnl_live_cpu_read(&context.entry);
    uint32_t old_mask=pnl_live_interrupts(0xc0u);
    int32_t status=pnl_live_validate(&context,1,0,1);
    uint32_t restored_from=pnl_live_interrupts(old_mask);
    report[3]=(uint32_t)status;report[4]=context.detail;report[5]=context.task;
    report[6]=context.stack_low;report[7]=context.stack_high;report[8]=context.entry.sp;
    report[9]=context.entry.cpsr;report[10]=context.entry.control;report[11]=context.entry.ttbr;
    report[12]=context.entry.dacr;report[13]=context.drive;report[14]=context.volume;
    report[15]=context.table;report[16]=context.table_mutex;report[17]=context.list_mutex;
    report[18]=context.serial_mutex;report[19]=old_mask;report[20]=restored_from;
    report[21]=*(const volatile uint32_t*)0x8fff000c;
    report[22]=4u<<((report[21]&7u)+((report[21]>>3)&7u));
    report[23]=*(const volatile uint32_t*)0x900a0000;
    report[24]=context.unmount_called;report[25]=context.remount_called;
    report[2]=2;report[31]=1;
    uint16_t title[24],body[100];const char *dlg[]={"DLG",0};
    char text[]="Status=00000000 Detail=00000000\nRAM MiB=00000000; close to return.";
    hex(text+7,report[3]);hex(text+23,report[4]);hex(text+40,report[22]);
    wide(title,"CX live task guard",24);wide(body,text,100);
    int mask=pn_control_irqs(0);pn_show_dialog(0,title,body,dlg);pn_control_irqs(mask);
    return (int)status;
}

/* Ordinary original VFS detach/remount through its native task and locks. */
#include <stdint.h>
#include "pn_live_vfs.h"
/* The Launcher diagnostic slot is CM-specific. This probe observes its own
 * stack report/context and has no diagnostic MMIO slot. These optional notes
 * do not control native lifecycle decisions or synthesize native returns. */
void pn_stage_note(uint32_t stage,uint32_t a,uint32_t b)
{ (void)stage;(void)a;(void)b; }
void pn_stage_failure(uint32_t error,uint32_t a,uint32_t b)
{ (void)error;(void)a;(void)b; }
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
    report[0]=0x43584359;report[1]=1;report[2]=1;
    int32_t status=pnl_live_begin(&context);
    report[3]=(uint32_t)status;report[4]=context.detail;report[5]=context.task;
    report[6]=context.stack_low;report[7]=context.stack_high;report[8]=context.entry.sp;
    report[9]=context.entry.cpsr;report[10]=context.entry.control;report[11]=context.entry.ttbr;
    report[12]=context.entry.dacr;report[13]=context.drive;report[14]=context.volume;
    report[15]=context.table;report[16]=context.table_mutex;report[17]=context.list_mutex;
    report[18]=context.serial_mutex;report[19]=context.old_preemption;
    report[20]=context.unmount_called;report[21]=context.unmount_status;
    report[22]=context.detached_verified;
    if(!status)pnl_live_restore(&context);
    report[23]=context.remount_called;report[24]=context.remount_status;
    report[25]=context.restored_verified;report[26]=context.stage;
    report[27]=context.drive;report[28]=context.volume;
    struct pnl_live_cpu final;pnl_live_cpu_read(&final);report[29]=final.cpsr;
    report[30]=(uint32_t)context.error;report[2]=2;report[31]=1;
    uint16_t title[24],body[100];const char *dlg[]={"DLG",0};
    char text[]="Status=00000000 Stage=00000000\nUnmount=00000000 Remount=00000000";
    hex(text+7,report[3]);hex(text+22,report[26]);hex(text+39,report[21]);hex(text+56,report[24]);
    wide(title,"CX native VFS cycle",24);wide(body,text,100);
    int mask=pn_control_irqs(0);pn_show_dialog(0,title,body,dlg);pn_control_irqs(mask);
    return (int)status;
}

/* Normal Documents PRG; original CX REL calls share the ordinary task context. */
#include <stdint.h>
#include "stock31_selected.h"
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void*,const void*,const char**);

static void wide(uint16_t *out,const char *in,uint32_t cap)
{ uint32_t i=0;while(in[i]&&i+1<cap){out[i]=(uint8_t)in[i];i++;}out[i]=0; }
static void hex(char *p,uint32_t v)
{ static const char d[]="0123456789abcdef";for(uint32_t i=0;i<8;i++)p[i]=d[(v>>(28-4*i))&15]; }
static void show(uint32_t bytes,uint32_t hash,uint32_t status)
{
    uint16_t title[24],body[100];const char *dlg[]={"DLG",0};
    char text[]="Original REL read/seek/close.\nBytes=00000000 FNV=00000000\nStatus=00000000; close to return.";
    hex(text+36,bytes);hex(text+49,hash);hex(text+65,status);
    wide(title,"CX native REL",24);wide(body,text,100);
    int mask=pn_control_irqs(0);pn_show_dialog(0,title,body,dlg);pn_control_irqs(mask);
}
static int equal(const uint8_t *a,const uint8_t *b,uint32_t n)
{ while(n--)if(*a++!=*b++)return 0;return 1; }

int pn_main(int argc,char **argv)
{
    volatile uint32_t report[16]={0};
    uint32_t cpsr;__asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if((cpsr&31)!=19 || !pn_stock31_matches(*(volatile uint32_t*)0x10000020,0x100,64u<<20))return 1;
    report[0]=0x43585246;report[1]=1;
    if(argc<1 || !argv || !argv[0] || argv[0][0]!='/')return 2;
    char path[220];uint32_t n=0;path[0]='A';path[1]=':';
    while(n<sizeof(path)-3 && argv[0][n]){path[n+2]=argv[0][n];n++;}
    if(argv[0][n])return 3;
    path[n+2]=0;
    uint8_t *buffer=pn_malloc(256),first[32],tail[16];
    if(!buffer)return 4;
    int32_t fd=pn_stock31_open_readonly(1,path);uint32_t status=0,total=0,hash=2166136261;
    report[2]=1;report[3]=(uint32_t)fd;
    if(fd<0){status=5;goto done;}
    int32_t size=pn_stock31_seek(fd,0,2);report[4]=(uint32_t)size;
    if(size<32 || size>65536){status=6;goto close;}
    report[9]=1;
    if(pn_stock31_seek(fd,0,0)!=0){status=7;goto close;}
    report[9]|=2;
    while(total<(uint32_t)size){
        int32_t got=pn_stock31_read(fd,buffer,256);report[7]++;
        if(got<=0 || got>256 || (uint32_t)got>(uint32_t)size-total){status=8;goto close;}
        if(!total){if(got<32){status=9;goto close;}for(n=0;n<32;n++)first[n]=buffer[n];}
        if(total+(uint32_t)got==(uint32_t)size){
            if(got<16){status=10;goto close;}
            for(n=0;n<16;n++)tail[n]=buffer[(uint32_t)got-16+n];
        }
        for(n=0;n<(uint32_t)got;n++)hash=(hash^buffer[n])*16777619u;
        total+=(uint32_t)got;
    }
    report[5]=total;report[6]=hash;
    if(pn_stock31_read(fd,buffer,256)!=0){status=11;goto close;}report[8]=1;
    if(pn_stock31_seek(fd,-16,2)!=size-16 || pn_stock31_read(fd,buffer,16)!=16 || !equal(buffer,tail,16)){
        status=12;goto close;}
    report[9]|=4;
    if(pn_stock31_seek(fd,-16,1)!=size-16 || pn_stock31_read(fd,buffer,8)!=8 || !equal(buffer,tail,8)){
        status=13;goto close;}
    report[9]|=8;
    if(pn_stock31_seek(fd,0,0)!=0 || pn_stock31_read(fd,buffer,32)!=32 || !equal(buffer,first,32)){
        status=14;goto close;}
    report[9]|=16;
close:
    report[10]=(uint32_t)pn_stock31_close(fd);fd=-1;
    if(!status && report[10])status=15;
    if(!status){
        fd=pn_stock31_open_readonly(1,path);report[11]=(uint32_t)fd;
        if(fd<0)status=16;
        else{
            if(pn_stock31_read(fd,buffer,32)!=32 || !equal(buffer,first,32))status=17;
            else report[12]=1;
            report[13]=(uint32_t)pn_stock31_close(fd);fd=-1;
            if(!status && report[13])status=18;
        }
    }
done:
    pn_free(buffer);report[14]=status;report[2]=2;report[15]=1;
    show(total,hash,status);return (int)status;
}

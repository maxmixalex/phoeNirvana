/* SPDX-License-Identifier: MIT
 * Dispatch a native executable before the ordinary document-open command
 * closes the current document. The original document path is shared with
 * both guests. Only an explicitly selected r2023 resource can start.
 */
#include <stdint.h>
#include "../save_service/cm24_file_io.h"
#include "../nest/pn_nest_native_cm24.h"
#include "../nest/pn_nest_utf8.h"
#include "../nest/pn_nest.h"
#include "pn_ndless_boot.h"
#include "pn_ndless_resource.h"
#include "../save_service/pn_guest_lifecycle64.h"
#include "../save_service/pn_guest_ui64.h"

#define FN(type,address) ((type)(uintptr_t)(address))
#define ARM __attribute__((target("arm")))
#define OPEN_DOCUMENT 0x1b59u
uint32_t pnnd_boot_phase;
#ifdef PNND_CX_RESOURCE
/* r2023 accepts argc=1, argv[0]="L" from a third-party launcher. Do not
 * start its installer or write the stock filesystem. Reuse the first-gen
 * LCD owner's live check and leave all upstream hardware checks intact. */
ARM static int cx_ready(void){
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if(((cpsr&31u)!=0x13u&&(cpsr&31u)!=0x1fu)||(cpsr&0xc0u))return 0;
    if(*(volatile const uint32_t *)0x10000020u!=PNG_OS_WORD ||
       (*(volatile const uint32_t *)0x900a0000u&0xffffffu)!=0x101u ||
       *(volatile const uint32_t *)PNND_CX_RESOURCE!=0x00475250u ||
       pnnest_native_cm24.active)return 0;
    return FN(int(*)(void),0x1153d000u)()==1;
}
ARM static int cx_activate(void){
    /* ARM926 has split data/instruction caches. Finish writing the admitted
     * RAM copy, including the first and last partial cache lines. */
    uint32_t first=PNND_CX_RESOURCE&~31u,end=PNND_CX_RESOURCE+PNND_RESOURCE_BYTES;
    for(uint32_t p=first;p<end;p+=32)
        __asm__ volatile("mcr p15,0,%0,c7,c10,1"::"r"(p):"memory");
    __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(0):"memory");
    for(uint32_t p=first;p<end;p+=32)
        __asm__ volatile("mcr p15,0,%0,c7,c5,1"::"r"(p):"memory");
    char mode[]="L";
    char *argv[]={mode,0};
    return FN(int(*)(int,char**),PNND_CX_RESOURCE+4u)(1,argv)==0;
}
#endif
ARM int pnapp_cm24_ndless_enabled(void){return pnnd_boot_phase==PNND_ACTIVE;}
ARM int pnapp_cm24_boot_ready(void){
    if(pnnd_boot_phase!=PNND_READY)return 0;
#ifdef PNND_CX_RESOURCE
    if(!cx_ready()){pnnd_boot_phase=PNND_DISABLED;return 0;}
    pnnd_boot_phase=PNND_STARTING;
    int ok=cx_activate();
#else
    pnnd_boot_phase=PNND_STARTING;
    /* This is the unchanged guarded initializer continuation. The former
     * lazy entry itself is now an enable-only gate for every old caller. */
    int ok=FN(int(*)(void),0x11533068u)();
#endif
    if(ok==1){pnnd_boot_phase=PNND_ACTIVE;return 0;}
    pnnd_boot_phase=PNND_FAILED;
    /* Upstream main installs global hooks and has no general rollback.
     * Never retry or resume writable UI after an attempted activation fails. */
    return PNNEST_IO;
}
static uint32_t word(uint32_t a){return *(const volatile uint32_t *)(uintptr_t)a;}
static int ram(uint32_t a,uint32_t n){return !(a&3u)&&a>=0x10000000u&&a<=PN_GUEST_RAM_END-n;}
static int text_ram(uint32_t a){return a>=0x10000000u&&a<=PN_GUEST_RAM_END-256u;}
static uint32_t length(const char*s){if(!s)return 256;for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}

/* This is read-only file selection, not Nest admission: project/queue names
 * remain ordinary readable names. Exclude only ambiguous path components. */
static int path_valid(const char*s){
    uint32_t n=length(s),begin=0;
    if(!n||n==256)return 0;
    for(uint32_t i=0;i<=n;i++)if(i==n||s[i]=='/'){
        uint32_t k=i-begin;
        if(!k||(k==1&&s[begin]=='.')||
           (k==2&&s[begin]=='.'&&s[begin+1]=='.')||
           !pnnest_utf8_component(s+begin,k))return 0;
        begin=i+1;
    }
    return 1;
}

static int selected_path(char path[256]){
    uint32_t root=word(PNGUI_APP_ROOT);if(!ram(root,0x6e8))return 0;
    uint32_t frame=word(root+0x6e4);if(!ram(frame,0x20))return 0;
    if(*(const volatile uint8_t *)(uintptr_t)(frame+0x1c)!=4u)return 0;
    uint32_t b=word(frame+0x10);
    if(!ram(b,0x3c0)||word(b)!=PNGUI_BROWSER_VTABLE||word(b+0x364)||word(b+0x37c)||
       (int32_t)word(b+0x374)<=0||pnnest_native_cm24.active)return 0;
    uint32_t item=FN(uint32_t(*)(uint32_t,void*),PNGUI_BROWSER_SELECTED)(b,0);
    uint32_t container=word(b+0x378);
    if(!ram(item,28)||word(item+4)||!ram(container,24))return 0;
    uint32_t name_address=word(item),tree=word(container+20);
    if(!text_ram(name_address)||!ram(tree,4))return 0;
    const char*name=(const char*)(uintptr_t)name_address;
    uint32_t n=length(name);if(!n||n==256||!path_valid(name))return 0;
    for(uint32_t i=0;i<n;i++)if(name[i]=='/')return 0;
    char relative[256]={0};
    if(FN(int32_t(*)(uint32_t,uint32_t,void*,char*),PNGUI_BROWSER_PARENT_PATH)
       (tree,item,0,relative)!=1)return 0;
    uint32_t p=length(relative);if(p==256||p+n>=256||(p&&relative[p-1]!='/'))return 0;
    for(uint32_t i=0;i<=n;i++)relative[p+i]=name[i];
    if(!path_valid(relative))return 0;
    const char*documents=FN(const char*(*)(void),PNG_GET_DOCUMENTS_DIR)();
    uint32_t d=length(documents);if(!d||d==256||documents[0]!='/')return 0;
    while(d>1&&documents[d-1]=='/')--d;
    if(d+1+p+n>CM24_CANONICAL_PATH_MAX_BYTES)return 0;
    for(uint32_t i=0;i<d;i++)path[i]=documents[i];
    path[d++]='/';
    for(uint32_t i=0;i<=p+n;i++)path[d+i]=relative[i];
    return 1;
}

static int executable(const char*path){
    const struct cm24_file_api*a=&cm24_native_file_api;
    struct cm24_nuc_stat st;
    if(a->stat(path,&st)||(st.mode&0xf000u)!=0x8000u||st.bytes<4u)return 0;
    int32_t fd=a->open(path,0x01u,0);if(fd<0)return 0;
    uint32_t signature=0;int32_t count=a->read(fd,&signature,4u),closed=a->close(fd);
    if(count!=4)return 0;
    int native=signature==0x00475250u||signature==0x544c4662u||signature==0x6e68655au;
    /* Once a native header is known, an I/O close failure must not fall into
     * the document-replacement path. Keep the current document and report it. */
    return native?(closed?-1:1):0;
}

static void failed(void){
    const char*language=FN(const char*(*)(void),PNGUI_LANGUAGE)();
    int zh=language&&language[0]=='z'&&language[1]=='h';
    static const char id[]="DLG PHOE - Native application";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    FN(void(*)(void*,const uint16_t*,const uint16_t*,const uint32_t*),PNG_SHOW_DIALOG_BOX2)
        (0,zh?u"无法打开":u"Unable to open",
         zh?u"无法运行此程序。":u"This program could not be run.",config);
}

__attribute__((noinline)) static void open_command(uint32_t command){
    if(command==OPEN_DOCUMENT){
        char path[256];
        int kind=selected_path(path)?executable(path):0;
        if(kind){
            /* No namespace lease or descriptor survives into the program.
             * The once-per-boot initializer has already checked guest identity,
             * LCD ownership and upstream argv[0]="L" activation. Missing
             * host resources disable this path as well as automatic startup.
             * Its loader owns validation, allocation, screen save/restore,
             * key release, interrupts and program cleanup exactly as before. */
            int ok=kind>0?pnapp_cm24_ndless_enabled():0;
            int rc=ok==1?FN(int(*)(const char*,void**),0x115023f0u)(path,0):0xdead;
            if(rc==0xdead)failed();
            return;
        }
    }
    FN(void(*)(uint32_t),PNG_REFRESH_DOCBROWSER)(command);
}
/* Keep the exact original callsite ARM while the bounded project dispatcher
 * uses Thumb-1, like the existing Nest browser action. */
ARM void pnapp_cm24_open_command(uint32_t command){open_command(command);}

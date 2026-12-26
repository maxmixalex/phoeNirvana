/* SPDX-License-Identifier: MIT
 * Bounded native browser action for a 6.4 guest. The original whole-file clipboard
 * keeps its memory protection. This action only queues a same-volume move. */
#include "../save_service/pn_guest_ui64.h"
#include "../save_service/pn_guest_lifecycle64.h"
#include "../save_service/pn_guest_64.h"
#include "pn_nest_native_cm24.h"
#include "pn_nest.h"
#define FN(type,address) ((type)(uintptr_t)(address))
#define MOVE_COMMAND 0x35u
#define NATIVE_ARM __attribute__((target("arm")))
static uint32_t word(uint32_t a){return *(const volatile uint32_t *)(uintptr_t)a;}
static int ram(uint32_t a,uint32_t n){return !(a&3u)&&a>=0x10000000u&&a<=PN_GUEST_RAM_END-n;}
static int text_ram(uint32_t a){return a>=0x10000000u&&a<=PN_GUEST_RAM_END-256;}
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}
static int chinese(void){const char *s=FN(const char *(*)(void),PNGUI_LANGUAGE)();return s&&s[0]=='z'&&s[1]=='h';}
static uint32_t browser(void) {
    uint32_t root=word(PNGUI_APP_ROOT);if(!ram(root,0x6e8))return 0;
    uint32_t frame=word(root+0x6e4);if(!ram(frame,0x20))return 0;
    uint32_t b=word(frame+0x10);
    return ram(b,0x3c0)&&word(b)==PNGUI_BROWSER_VTABLE?b:0;
}
static int selection(char relative[256],uint32_t *kind,uint32_t *bytes,uint32_t *owner) {
    uint32_t b=browser();if(!b||pnnest_native_cm24.active||
       FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)()||word(b+0x364)||word(b+0x37c))return PNNEST_BUSY;
    int32_t index=(int32_t)word(b+0x374);if(index<=0)return PNNEST_INVALID;
    uint32_t item=FN(uint32_t (*)(uint32_t,void *),PNGUI_BROWSER_SELECTED)(b,0);
    uint32_t container=word(b+0x378);
    if(!ram(item,28)||!ram(container,24))return PNNEST_INVALID;
    uint32_t address=word(item),rootlist=word(container+20);
    if(!text_ram(address)||!ram(rootlist,4))return PNNEST_INVALID;
    const char *name=(const char *)(uintptr_t)address;
    uint32_t n=length(name);if(!n||n==256||!pnnest_path_valid(name))return PNNEST_INVALID;
    for(uint32_t i=0;i<n;i++)if(name[i]=='/')return PNNEST_INVALID;
    for(uint32_t i=0;i<256;i++)relative[i]=0;
    if(FN(int32_t (*)(uint32_t,uint32_t,void *,char *),PNGUI_BROWSER_PARENT_PATH)
       (rootlist,item,0,relative)!=1)return PNNEST_INVALID;
    uint32_t p=length(relative);if(p==256||p+n>=256)return PNNEST_LIMIT;
    /* The original tree resolver returns a relative parent ending in '/'. */
    if(p&&relative[p-1]!='/')return PNNEST_INVALID;
    for(uint32_t i=0;i<=n;i++)relative[p+i]=name[i];
    if(!pnnest_path_valid(relative))return PNNEST_INVALID;
    *kind=word(item+4)?PNNEST_DIRECTORY:PNNEST_REGULAR;*bytes=word(item+12);*owner=b;
    return 0;
}
static void status(void *parent,int result) {
    if(!result)return;
    int zh=chinese();const uint16_t *body;uint16_t english[192];
    if(result==PNNEST_CONFLICT)body=zh?u"已存在同名文件，或所选文件已改变。文件未移动。":
        pnnest_cm24_english(english,"A file with this name already exists, or the selection changed. Nothing was moved.");
    else if(result==PNNEST_LOW_BATTERY)body=zh?u"电量不足或无法读取电量。文件未移动。":
        pnnest_cm24_english(english,"Battery is low or unavailable. Nothing was moved.");
    else if(result==PNNEST_NO_SPACE)body=zh?u"空间不足。文件未移动。":
        pnnest_cm24_english(english,"Not enough storage space. Nothing was moved.");
    else if(result==PNNEST_NO_MEMORY)body=zh?u"内存不足。文件未移动。":
        pnnest_cm24_english(english,"Not enough memory. Nothing was moved.");
    else body=zh?u"请先关闭文档，再选择文件或文件夹。":
        pnnest_cm24_english(english,"Close the document first, then select a file or folder.");
    static const char id[]="DLG PHOE - Nest queue action";const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    FN(void (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),PNG_SHOW_DIALOG_BOX2)
        (parent,zh?u"移到 Nest":u"Move to Nest",body,config);
}
__attribute__((noinline)) static void move_activate(void *parent,uint32_t command,uint32_t event) {
    if(command!=MOVE_COMMAND||(event!=0x14c0bu&&event!=0x14c0du))return;
    char relative[256];uint32_t kind=0,bytes=0,b=0;int rc=selection(relative,&kind,&bytes,&b);
    if(!rc) {
        /* Selecting this command is an explicit move request. No modal UI
         * intervenes between resolving selection and the guarded operation. */
        rc=pnnest_cm24_stage_selection(relative,kind,bytes);
        if(!rc&&browser()==b)FN(void (*)(uint32_t),PNGUI_BROWSER_REFRESH)(b);
    }
    status(parent,rc);
}
NATIVE_ARM void pnnest_cm24_move_activate(void *parent,uint32_t command,uint32_t event){
    move_activate(parent,command,event);
}
NATIVE_ARM void pnnest_cm24_context_menu(void *context,void *menu) {
    FN(void (*)(void *,void *),PNGUI_BROWSER_MENU)(context,menu);
    if(!menu||!browser())return;
    void *item=FN(void *(*)(const uint16_t *,uint32_t,void *,uint32_t),PNGUI_MENU_CREATE)
        (chinese()?u"移到 Nest":u"Move to Nest",MOVE_COMMAND,(void *)pnnest_cm24_move_activate,0);
    if(!item)return;
    FN(void (*)(void *,uint32_t),PNGUI_MENU_ENABLE)(item,1);
    FN(void (*)(void *,void *),PNGUI_MENU_APPEND)(menu,item);
}

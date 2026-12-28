/* SPDX-License-Identifier: MIT
 * Shared product labels and read-only status for the CM and CX guests.
 * No file opening, initialization, USB requests or cached model values.
 */
#define PNUI_MORE 0x35u
struct pnui_text {
    char locale[6];
    uint16_t label,question,about,on,off,fields;
};
struct pnui_page {
    uint32_t magic,version,phase,sectors;
    uint16_t model,stock,guest,ram,build,ram_name,ndless,unknown,footer,unit,reserved[3];
    struct pnui_text text[13];
};
_Static_assert(sizeof(struct pnui_page)==276,"settings page offsets");
#ifdef PNUI_LINKED
extern const struct pnui_page pnui_table;
#define PNUI (&pnui_table)
extern const struct pnui_text *localized(void);
#else
#ifdef PN_CX_UI_PAGE
#define PNUI ((const struct pnui_page *)(uintptr_t)PN_CX_UI_PAGE)
#define PNUI_LANGUAGE PNGUI_LANGUAGE
#define PNUI_GC 0x10021968u
#define PNUI_WIDTH 0x1004cad4u
#define PNUI_DIALOG PNG_SHOW_DIALOG_BOX2
#else
#define PNUI ((const struct pnui_page *)(uintptr_t)0x11716000u)
#define PNUI_LANGUAGE 0x10061c3cu
#define PNUI_GC 0x10021964u
#define PNUI_WIDTH 0x1004cbfcu
#define PNUI_DIALOG 0x10041648u
#endif
static const uint16_t pnui_name[]=u"phoeNirvana";
static const struct pnui_text *localized(void) {
    const char *s=FN(const char *(*)(void),PNUI_LANGUAGE)();
    if(s&&s[0]&&s[1]){
        for(unsigned i=1;i<13u;i++){
            const char *t=PNUI->text[i].locale;
            if(s[0]!=t[0]||s[1]!=t[1])continue;
            if(!t[2]||(!s[2]&&i==11u)||(s[2]=='_'&&s[3]==t[3]&&s[4]==t[4]))
                return PNUI->text+i;
        }
    }
    return PNUI->text;
}
#ifndef PN_CX_UI_PAGE
static int pnui_is_cm_cas(void) {
    /* Native UI stacks may be mapped at 0x1800xxxx. The readout service
     * accepts only direct-map RAM. Use two private words on the menu page;
     * always require a fresh successful read, including after a prior OK. */
    static uint32_t product,revision;
    return FN(int (*)(uint32_t *,uint32_t *),0x1171300cu)(&product,&revision)==0
           && product==0x11u;
}

/* Native Handheld Status > About requests only the model token between
 * localized TI-Nspire and CAS. Like the original resource, this string is
 * borrowed. Preserve the original lookup if the CM handoff is unavailable. */
const uint16_t *pnui_about_model(void) {
    static const uint16_t token[]=u"CM-C";
    if(pnui_is_cm_cas())return token;
    return FN(const uint16_t *(*)(void),0x10a41228u)();
}

#endif
#endif
#define PNUI_STRING(o) ((const uint16_t *)((uintptr_t)PNUI+(o)))

#ifdef PNUI_LINKED
#include "guest_storage.h"
PN_STORAGE_CODE
#endif
static const uint16_t *pnui_mib(uint16_t size[9], unsigned mib) {
    const uint16_t *s;
    unsigned n=0, d=0;
    if(!mib || mib>=1000u)return PNUI_STRING(PNUI->unknown);
    while(mib>=100u){++d;mib-=100u;}
    if(d)size[n++]='0'+d;
    d=0;
    while(mib>=10u){++d;mib-=10u;}
    if(d||n)size[n++]='0'+d;
    size[n++]='0'+mib;
    for(s=PNUI_STRING(PNUI->unit);*s && n<8u;)size[n++]=*s++;
    size[n]=0;
    return size;
}

/* Keep the native About text view, separator rules, scroll and local OK
 * button. The owner destroys the dialog synchronously on Enter or Esc. */
#ifdef PNUI_LINKED
__attribute__((noinline)) static void pnui_render(void *parent) {
#else
__attribute__((target("thumb"),noinline))
static void pnui_show(void *parent) {
#endif
    uint32_t config[2]={(uint32_t)(uintptr_t)"DLG PHOE - About",0};
    const struct pnui_text *t=localized();
#ifdef PNUI_LINKED
    const struct pn_platform_identity *id=pn_guest_identity();
    const struct pnui_disk_text *labels=pnui_disk_labels(t);
    uint16_t ram[9],version[16],storage[2][48];
#elif defined(PN_CX_UI_PAGE)
    /* The CX launcher admitted only the exact non-CAS host before loading
     * this profile. Never call the CM board-service entry on a CX. */
    int known=1;
#else
    int known=pnui_is_cm_cas();
#endif
    uint32_t phase=*(volatile const uint32_t *)(uintptr_t)PNUI->phase;
    uint32_t disk=*(volatile const uint32_t *)(uintptr_t)PNUI->sectors;
    #ifdef PNUI_LINKED
    uint16_t title[32],body[424];
#else
    uint16_t title[32],body[328];
#endif
    uint16_t *w=body;
    const uint16_t *s=PNUI_STRING(t->about);
    unsigned n=0;
    while(s[n]&&s[n]!='.'&&n<31){ title[n]=s[n];++n; }
    title[n]=0;
    const uint16_t *unknown=PNUI_STRING(PNUI->unknown);
    const uint16_t *values[]={
#ifdef PNUI_LINKED
        id?pnui_device(id->manufacturing_product):unknown,
        id?pnui_stock(id->original_OS_signature):unknown,pnui_version(version,unknown),
        id?pnui_mib(ram,id->ram_profile_bytes>>20):unknown,
        unknown, /* Virtual and host disk rows filled from the same snapshot below. */
#else
        PNUI_STRING(known?PNUI->model:PNUI->unknown),
        PNUI_STRING(known?PNUI->stock:PNUI->unknown),PNUI_STRING(PNUI->guest),PNUI_STRING(known?PNUI->ram:PNUI->unknown),
#endif
        unknown,PNUI_STRING(phase==4u?t->on:t->off),PNUI_STRING(PNUI->build)
    };
    /* The active FAT volume reports 2 KiB sectors. Format the mounted size,
     * independent of the capacities offered by any particular launcher. */
    uint16_t size[9];
    if(!(disk&511u))values[4]=pnui_mib(size,disk>>9);
    const uint16_t *keys=PNUI_STRING(t->fields);
#ifdef PNUI_LINKED
    pnui_disk_rows(labels,disk,storage,values+4);
    uint32_t gc=png_gc();
#else
    uint32_t gc=FN(uint32_t (*)(void),PNUI_GC)();
#endif
    for(unsigned i=0;i<sizeof(values)/sizeof(*values);++i){
#ifdef PNUI_LINKED
        /* The seed owns five packed labels. Advance past its old host label
         * without using it and insert a new live host storage row. */
        if(i==1){
            while(*keys)++keys;
            ++keys;
        }
        s=i==1?labels->os:i==3?PNUI_STRING(PNUI->ram_name):i==5?labels->disk:
            i==6?PNUI_STRING(PNUI->ndless):keys;
#else
        s=i==3?PNUI_STRING(PNUI->ram_name):i==5?PNUI_STRING(PNUI->ndless):keys;
#endif
        const uint16_t *key=s;
        while(*s)*w++=*s++;
        if(key==keys)keys=s+1;
#ifdef PNUI_LINKED
        int width=gc?png_width(gc,10,key,0,s-key):100;
#else
        int width=gc?FN(int (*)(uint32_t,int,const uint16_t *,int,int),PNUI_WIDTH)
                    (gc,10,key,0,s-key):100;
#endif
        /* Native face 10 advances four pixels per ASCII space. Saturate
         * unsupported metrics; the builder budgets 18 spaces per row. */
        unsigned pad=(width>=24&&width<94)?(97u-(unsigned)width)/4u:1u;
        while(pad--)*w++=' ';
        for(s=values[i];*s;)*w++=*s++;
#ifdef PNUI_LINKED
        /* The selected PNOS supplies the edition. A debug CX can run CAS
         * while the hardware line still reads TI-Nspire CX. */
        if(i==2)
            for(s=PNUI_STRING(PNUI->guest);*s;)*w++=*s++;
#endif
        *w++='\n';
    }
#ifndef PNUI_LINKED
    *w++='\n';
#endif
    for(s=PNUI_STRING(PNUI->footer);*s;)*w++=*s++;
    *w=0;
#ifdef PNUI_LINKED
    pnui_about_dialog(parent,title,body,config);
#else
    FN(void (*)(void *,const uint16_t *,const uint16_t *,uint32_t *),PNUI_DIALOG)
        (parent,title,body,config);
#endif
}

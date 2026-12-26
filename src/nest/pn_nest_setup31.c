/* SPDX-License-Identifier: MIT */
#include "pn_nest_setup31.h"
#ifdef PNNS_REL_PROFILE
#include "../nest/pn_nest_rel_api.h"
#else
#define PNNS_REL_ATTRIBUTES 0x10396fa8U
#define PNNS_REL_MKDIR 0x10396518U
#define PNNS_REL_SPACE 0x10395410U
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
static uint32_t length(const char *s){uint32_t n=0;while(n<256&&s[n])++n;return n;}
static uint8_t lower(uint8_t c){return c>='A'&&c<='Z'?(uint8_t)(c+32):c;}
static int attributes(const char *path,uint8_t *attribute){
    /* Original REL operation-table slot 12. Unlike Find_First/stat, its
     * lower status is individually translated, not collapsed to no match.
     * Output is written only on native success. No enumeration cursor. */
    *attribute=0;
    return FN(int32_t (*)(uint8_t *,const char *),PNNS_REL_ATTRIBUTES)(attribute,path);
}
static int directory(const char *path){
    uint8_t attribute;int rc=attributes(path,&attribute);
    if(rc)return -6102;
    return (attribute&0x10u)&&!(attribute&0x0eu)?0:-6104;
}
int pnnest_setup31(const struct pnnest_handoff *r){
    if(!pnnest_handoff_valid(r,PNNEST_BOOT_CONTEXT_BYTES,PNNEST_STOCK_SIGNATURE)||r->reserved!=1)return -6101;
    uint32_t q=length(r->launcher_queue),d=length(r->host_documents);
    if(q<d+5||d<4)return -6101;
    for(uint32_t i=0;i<d;i++)
        if(lower((uint8_t)r->launcher_queue[i])!=lower((uint8_t)r->host_documents[i]))return -6101;
    char path[256];
    for(uint32_t i=0;i<d;i++)path[i]=r->host_documents[i];
    path[d-1]=0;
    int rc=directory(path);if(rc)return rc;
    for(uint32_t i=0;i<q;i++)path[i]=r->launcher_queue[i];
    /* Capture validation proves the exact terminal "\\nest\\". */
    path[q-6]=0;
    rc=directory(path);if(rc)return rc;
    path[q-6]='\\';path[q-1]=0;
    uint8_t attribute;rc=attributes(path,&attribute);
    if(!rc)return (attribute&0x10u)&&!(attribute&0x0eu)?0:-6104;
    if(rc!=-3024)return -6102;
    rc=FN(int32_t (*)(const char *),PNNS_REL_MKDIR)(path);
    if(rc&&rc!=-3025)return -6102;
    /* The original mkdir refuses existing objects. A racing directory is
     * acceptable only after a successful exact type query. Never replace. */
    return directory(path);
}

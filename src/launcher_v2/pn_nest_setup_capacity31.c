/* SPDX-License-Identifier: MIT */
#include "pn_nest_setup_capacity31.h"
#include "../nest/pn_nest_setup31.h"
#include "../nest/pn_nest_capacity.h"
#ifdef PNNS_REL_PROFILE
#include "../nest/pn_nest_rel_api.h"
#else
#define PNNS_REL_ATTRIBUTES 0x10396fa8U
#define PNNS_REL_MKDIR 0x10396518U
#define PNNS_REL_SPACE 0x10395410U
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
struct namespace_identity { uint32_t mount,table,drive;uint16_t handle; };
static int aligned(uint32_t p,uint32_t bytes) {
#ifdef PNNS_REL_PROFILE
    return !(p&3u)&&p>=0x10000000u&&p<=0x10000000u+PN_STOCK31_RAM-bytes;
#else
    return !(p&3u)&&p>=0x10000000u&&p<=0x12000000u-bytes;
#endif
}
static int identity(const struct pnnest_handoff *r,struct namespace_identity *id) {
#ifdef PNNS_REL_PROFILE
    (void)r;
    uint32_t q=PNR31_FX_MOUNT,d=q;
    uint32_t drive=*(const volatile uint32_t *)(uintptr_t)PNNS_DRIVE_HEAD;
    const uint32_t open_entry=PN_STOCK31_OPEN;
#else
    if(FN(int32_t (*)(void),0x1036a0e8u)()!=0)return -6102;
    uint32_t q=FN(uint32_t (*)(const char *),0x1036d4bcu)(r->launcher_queue);
    uint32_t d=FN(uint32_t (*)(const char *),0x1036d4bcu)(r->host_documents);
    const uint32_t open_entry=0x10395630u;
    uint32_t drive=*(const volatile uint32_t *)(uintptr_t)0x10b22ed0u;
#endif
    if(q!=d||!aligned(q,0x20))return -6102;
    uint32_t table=*(const volatile uint32_t *)(uintptr_t)q;
    if(!aligned(table,0x60)||
       *(const volatile uint32_t *)(uintptr_t)(table+0x10)!=open_entry||
       *(const volatile uint32_t *)(uintptr_t)(table+0x5c)!=PNNS_REL_SPACE)return -6102;
    if(!aligned(drive,0x228)||*(const volatile uint32_t *)(uintptr_t)(drive+4)||
       *(const volatile uint32_t *)(uintptr_t)(drive+0x10)!=0x55aaaa55u||
       *(const volatile uint32_t *)(uintptr_t)(drive+0x220)!=1)return -6102;
    uint16_t handle=*(const volatile uint16_t *)(uintptr_t)(q+0x16);
    if(handle==UINT16_MAX||handle!=*(const volatile uint16_t *)(uintptr_t)(drive+0x21c))return -6102;
    id->mount=q;id->table=table;id->drive=drive;id->handle=handle;return 0;
}
static int same(const struct pnnest_handoff *r,const struct namespace_identity *before) {
    struct namespace_identity after;
    if(identity(r,&after))return 0;
    return before->mount==after.mount&&before->table==after.table&&
           before->drive==after.drive&&before->handle==after.handle;
}
static uint8_t lower(uint8_t c){return c>='A'&&c<='Z'?(uint8_t)(c+32):c;}
static uint32_t length(const char *s){
    if(!s)return 256;
    for(uint32_t n=0;n<256;n++)if(!s[n])return n;
    return 256;
}
int pnnest_launcher_argument31(const char *program,const char *documents,const char **normalized) {
    uint32_t n=length(program),d=length(documents);
    if(!normalized||!n||n==256||d<2||d==256||program[0]!='/'||documents[0]!='/')return -6101;
    if(documents[d-1]=='/')--d;
    if(d<2)return -6101;
    const char *candidate=program;
    if(n>1&&program[1]=='/') {
        if(n<3||program[2]=='/')return -6101;
        ++candidate;--n;
    }
    /* Bind the observed spelling to the actual getter's local namespace,
     * including its component boundary. Never reinterpret //host/path. */
    if(n<=d+1||candidate[d]!='/')return -6101;
    for(uint32_t i=0;i<d;i++)
        if(lower((uint8_t)candidate[i])!=lower((uint8_t)documents[i]))return -6101;
    char checked_queue[256];
    if(pnnest_launcher_queue(candidate,checked_queue))return -6101;
    *normalized=candidate;return 0;
}
int pnnest_launcher_capture31(struct pnnest_handoff *out,uint32_t bytes,
                             const char *program,uint32_t signature) {
    if(!out||bytes!=PNNEST_BOOT_CONTEXT_BYTES||signature!=PNNEST_STOCK_SIGNATURE)return -6101;
    const char *documents=FN(const char *(*)(void),0x10005d40u)();
    const char *normalized;
    int rc=pnnest_launcher_argument31(program,documents,&normalized);
    if(rc)return rc;
    return pnnest_handoff_capture_native(out,bytes,normalized,signature);
}
static int directory(const char *path) {
    uint8_t attribute=0;
    if(FN(int32_t (*)(uint8_t *,const char *),PNNS_REL_ATTRIBUTES)(&attribute,path))return -6102;
    return (attribute&0x10u)&&!(attribute&0x0eu)?0:-6104;
}
int pnnest_setup_capacity31(const struct pnnest_handoff *r) {
    if(!pnnest_handoff_valid(r,PNNEST_BOOT_CONTEXT_BYTES,PNNEST_STOCK_SIGNATURE)||r->reserved!=1)return -6101;
    uint32_t q=0,d=0;while(r->launcher_queue[q])++q;while(r->host_documents[d])++d;
    if(q<d+5||d<4)return -6101;
    for(uint32_t i=0;i<d;i++)
        if(lower((uint8_t)r->launcher_queue[i])!=lower((uint8_t)r->host_documents[i]))return -6101;
    struct namespace_identity before;
    if(identity(r,&before))return -6102;
    char path[256];for(uint32_t i=0;i<q;i++)path[i]=r->launcher_queue[i];path[q-1]=0;
    uint8_t attribute=0;
    int rc=FN(int32_t (*)(uint8_t *,const char *),PNNS_REL_ATTRIBUTES)(&attribute,path);
    if(!same(r,&before))return -6102;
    if(!rc) {
        if(!(attribute&0x10u)||(attribute&0x0eu))return -6104;
        /* This branch must stay read-only even if a directory disappears
         * between checks. Calling setup31 here could otherwise recreate it
         * without the capacity admission that only the missing branch has. */
        for(uint32_t i=0;i<d;i++)path[i]=r->host_documents[i];
        path[d-1]=0;
        rc=directory(path);
        if(!rc) {
            for(uint32_t i=0;i<q;i++)path[i]=r->launcher_queue[i];
            path[q-6]=0;
            rc=directory(path);
            if(!rc) {path[q-6]='\\';path[q-1]=0;rc=directory(path);}
        }
        if(!same(r,&before))return -6102;
        return rc;
    }else {
        if(rc!=-3024)return -6102;
        /* This is the independently bounded stock physical volume ceiling,
         * not an inner-container capacity or a guessed REL handle for A:. */
        rc=pnnest_capacity_check(FN(pnnest_capacity_api *,PNNS_REL_SPACE),before.handle,
            r->host_documents,59008u*2048u,0,0,1);
        if(!same(r,&before))return -6102;
        if(rc)return rc;
    }
    rc=pnnest_setup31(r);
    if(!same(r,&before))return -6102;
    return rc;
}
#ifdef PN_DISK_FAMILY
/* Run on the same stock mount as the captured launcher directory. */
int pnnest_disk_space31(const struct pnnest_handoff *r,uint32_t bytes) {
    struct namespace_identity before;
    if(!pnnest_handoff_valid(r,PNNEST_BOOT_CONTEXT_BYTES,PNNEST_STOCK_SIGNATURE)||
       r->reserved!=1||identity(r,&before))return -6102;
    int rc=pnnest_capacity_check(FN(pnnest_capacity_api *,PNNS_REL_SPACE),before.handle,
        r->host_documents,59008u*2048u,bytes,1,1);
    return same(r,&before)?rc:-6102;
}

#include "../boot_storage/pn_instance.h"
int pnnest_instance31(struct pnnest_handoff *r,const char *name) {
    unsigned stem=pn_disk_stem(name);
    if(!stem||!pnnest_handoff_valid(r,PNNEST_BOOT_CONTEXT_BYTES,PNNEST_STOCK_SIGNATURE)||r->reserved!=1)
        return -6101;
    unsigned base=length(r->launcher_queue)-5;
    if(base+stem+sizeof(".pnsc.tns")>128)return -6101;
    struct namespace_identity mount;
    if(identity(r,&mount))return -6102;
    char path[160];
    for(unsigned i=0;i<base;i++)path[i]=r->launcher_queue[i];
    path[base]='p';path[base+1]='n';path[base+2]='-';
    for(unsigned i=0;i<stem;i++)path[base+3+i]=name[i];
    unsigned n=base+3+stem;
    path[n]=0;
    uint8_t attr=0;
    int rc=FN(int32_t (*)(uint8_t *,const char *),PNNS_REL_ATTRIBUTES)(&attr,path);
    if(!same(r,&mount))return -6102;
    if(rc==-3024) {
        rc=pnnest_capacity_check(FN(pnnest_capacity_api *,PNNS_REL_SPACE),mount.handle,
            r->host_documents,59008u*2048u,0,0,2);
        if(rc||!same(r,&mount))return rc?rc:-6102;
        rc=FN(int32_t (*)(const char *),PNNS_REL_MKDIR)(path);
        if(rc&&rc!=-3025)return -6102;
        rc=directory(path);
        if(rc)return rc;
    }else if(rc)return -6102;
    else if(!(attr&0x10u)||(attr&0x0eu))return -6104;
    /* The capture derives the queue from the parent. Only the directory
     * is used, no launcher or disk is copied there. */
#ifdef PNNS_REL_PROFILE
    path[n]='\\';path[n+1]='x';path[n+2]=0;
    rc=pnnest_handoff_native_paths(r,path,r->host_documents);
#else
    for(unsigned i=2;i<n;i++)path[i-2]=path[i]=='\\'?'/':path[i];
    path[n-2]='/';path[n-1]='x';path[n]=0;
    rc=pnnest_launcher_capture31(r,PNNEST_BOOT_CONTEXT_BYTES,path,PNNEST_STOCK_SIGNATURE);
#endif
    if(rc||!same(r,&mount))return -6102;
    char checked[128];
    if(!pn_instance_path(checked,r->launcher_queue))return -6101;
    for(unsigned i=0;i<stem+sizeof(".pnsc.tns");i++)
        if(pn_ascii_fold((uint8_t)checked[base+i])!=pn_ascii_fold((uint8_t)name[i]))return -6101;
    return 0;
}
#endif

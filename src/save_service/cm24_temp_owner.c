/* SPDX-License-Identifier: MIT */
#include "pn_guest_lifecycle64.h"
#include "cm24_temp_owner.h"
#include "cm24_namespace_queue.h"
#define FN(t,a) ((t)(uintptr_t)(a))
#define MOUNT PNGL_MOUNT
#define VFS_RECORDS PNG_VFS_RECORDS
#define POSIX_MAP PNG_POSIX_MAP
#define POSIX_RECORDS PNG_POSIX_RECORDS
volatile struct pnft_cm24_state pnft_cm24;
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static uint16_t half(uint32_t a){return *(volatile uint16_t *)(uintptr_t)a;}
static int ram(uint32_t a,uint32_t n){return !(a&3u)&&a>=0x10000000u&&a<=PN_GUEST_RAM_END-n;}
static uint32_t cpsr(void){uint32_t x;__asm__ volatile("mrs %0,cpsr":"=r"(x));return x;}
static uint32_t current(void){return FN(uint32_t (*)(void),PNG_CURRENT_TASK)();}
static int normal(void){uint32_t s=cpsr();return ((s&31u)==0x13u||(s&31u)==0x1fu)&&!(s&0xc0u);}
static uint32_t length(const char *s){uint32_t n=0;while(n<256u&&s[n])n++;return n;}
static int same(const char *a,const char *b){
    if(length(a)>=256u||length(b)>=256u)return 0;
    return FN(int (*)(const char *,const char *),PNG_REL_COMPARE)(a,b)==0;
}
static int lease(struct pnns_cm24_lease *l){
    return l&&l->active&&!l->release_fault&&l->owner_entered&&l->drive_acquired&&l->list_acquired&&
        l->task==current()&&word(PNGL_EXECUTE)==l->task&&ram(l->drive,0x224)&&
        word(l->drive+0x14)==l->task&&word(l->drive+0x18)==1u&&
        l->mount==MOUNT&&word(MOUNT)==PNGL_A_OPS&&word(MOUNT+12)==1u&&
        word(MOUNT+16)==1u&&half(MOUNT+22)==l->handle&&
        pnq_cm24.active&&pnq_cm24.owner==l->task&&pnq_cm24.lease==(uint32_t)(uintptr_t)l&&
        pnq_cm24.vfs_mask==255u&&pnq_cm24.list_depth==1u;
}
static int describe(uint32_t table,uint32_t handle,uint32_t owner,int32_t fd,struct pnft_identity *out){
    if(fd<0||fd>=50||!out||!ram(table,12))return PNFT_IDENTITY;
    uint32_t n=word(POSIX_MAP+4u*(uint32_t)fd),p=POSIX_RECORDS+0x228u*(uint32_t)fd;
    if(n>=10u||word(p)!=(uint32_t)fd)return PNFT_IDENTITY;
    uint32_t v=VFS_RECORDS+16u*n,m=word(v+4),slot=word(v),capacity=half(table+8),entries=word(table+4);
    if(m!=MOUNT||!(word(v+8)&1u)||word(v+12)!=word(m+0x1c)||
       word(m)!=PNGL_A_OPS||word(m+12)!=1u||half(m+22)!=handle||
       !capacity||capacity>128u||slot>=capacity||!ram(entries,capacity*0x368u))return PNFT_IDENTITY;
    uint32_t e=entries+slot*0x368u;
    if(word(e+0x35c)!=1u||word(e+0x354)!=table||half(e+0x358)!=handle||
       half(e+0x360)!=slot||word(e+0x364)!=owner||word(e+4))return PNFT_IDENTITY;
    *out=(struct pnft_identity){(uint32_t)fd,n,v,m,word(v+12),slot,e,word(e+0x240),
        table,handle,owner,half(e+0x244),word(p+0x214)};
    return PNFT_OK;
}
int pnft_cm24_describe(struct pnns_cm24_lease *l,int32_t fd,struct pnft_identity *out){
    if(!normal()||!lease(l))return PNFT_CONTEXT;
    return describe(l->table,l->handle,l->task,fd,out);
}
static int bound(void){
    struct pnft_identity now;
    if(!pnft_cm24.active||pnft_cm24.phase!=PNFT_HELD||pnft_cm24.result||
       describe(pnft_cm24.table,pnft_cm24.identity.drive_handle,pnft_cm24.owner,pnft_cm24.descriptor,&now))return 0;
    const uint32_t *a=(const uint32_t *)&now;
    const volatile uint32_t *b=(const volatile uint32_t *)&pnft_cm24.identity;
    for(uint32_t i=0;i<sizeof(now)/4;i++)if(a[i]!=b[i])return 0;
    return same((const char *)(uintptr_t)(now.entry+0x254),(const char *)pnft_cm24.canonical);
}
int pnft_cm24_arm(struct pnns_cm24_lease *l,const char *path){
    if(!normal()||!lease(l)||pnft_cm24.active||!path||length(path)>=256u)return PNFT_CONTEXT;
    char name[256];
    int rc=FN(int (*)(const char *,uint32_t,char *),PNG_REL_CANONICAL)(path,1,name);
    if(rc||name[0]!='\\'||!name[1]||length(name)>=256u)return PNFT_PATH;
    for(uint32_t i=0;i<sizeof(pnft_cm24)/4;i++)((volatile uint32_t *)&pnft_cm24)[i]=0;
    pnft_cm24.owner=l->task;pnft_cm24.drive=l->drive;pnft_cm24.table=l->table;
    pnft_cm24.mount=l->mount;pnft_cm24.generation=word(l->mount+0x1c);pnft_cm24.descriptor=-1;
    for(uint32_t i=0;i<=length(name);i++)pnft_cm24.canonical[i]=name[i];
    pnft_cm24.phase=PNFT_ARMED;pnft_cm24.active=1;return PNFT_OK;
}
int pnft_cm24_bind(struct pnns_cm24_lease *l,int32_t fd){
    if(!normal()||!lease(l)||!pnft_cm24.active||pnft_cm24.phase!=PNFT_ARMED||
       pnft_cm24.owner!=l->task||pnft_cm24.drive!=l->drive)return PNFT_CONTEXT;
    struct pnft_identity id;
    pnft_cm24.descriptor=fd;
    if(describe(l->table,l->handle,l->task,fd,&id))return pnft_cm24.result=PNFT_IDENTITY;
    pnft_cm24.identity=id;
    if(id.REL_mode!=0x501u||id.POSIX_flags!=0x32u||
       id.generation!=pnft_cm24.generation||
       !same((const char *)(uintptr_t)(id.entry+0x254),(const char *)pnft_cm24.canonical))
        return pnft_cm24.result=PNFT_IDENTITY;
    pnft_cm24.phase=PNFT_HELD;
    return PNFT_OK;
}
int pnft_cm24_entry(struct pnns_cm24_lease *l,uint32_t entry,uint32_t slot){
    /* Called only while the native table mutex and masked admission are held.
     * Pure reads/comparison: no second table/VFS obtain under the table lock. */
    if(!pnft_cm24.active||pnft_cm24.phase!=PNFT_HELD||pnft_cm24.owner!=l->task||
       pnft_cm24.table!=l->table||pnft_cm24.drive!=l->drive||
       entry!=pnft_cm24.identity.entry||slot!=pnft_cm24.identity.driver_slot)return 0;
    ++pnft_cm24.identity_checks;
    if(!bound()){++pnft_cm24.identity_failures;return 0;}return 1;
}
int pnft_cm24_archive_ready(const char *path){
    if(!normal()||current()!=pnft_cm24.owner||!bound()||!path)return 0;
    char name[256];
    if(FN(int (*)(const char *,uint32_t,char *),PNG_REL_CANONICAL)(path,1,name))return 0;
    return same(name,(const char *)pnft_cm24.canonical);
}
int pnft_cm24_drop_descriptor(struct pnns_cm24_lease *l){
    if(!normal()||!lease(l)||pnft_cm24.owner!=l->task||!bound())return PNFT_IDENTITY;
    pnft_cm24.phase=PNFT_CLOSING;++pnft_cm24.close_calls;
    int rc=FN(int (*)(int32_t),PNG_CLOSE)(pnft_cm24.descriptor);pnft_cm24.close_status=rc;
    if(rc||word(POSIX_MAP+4u*(uint32_t)pnft_cm24.descriptor)!=0xffffffffu||
       (word(pnft_cm24.identity.vfs_record+8)&1u)||word(pnft_cm24.identity.entry+0x35c))
        return pnft_cm24.result=PNFT_CLOSE;
    pnft_cm24.descriptor=-1;pnft_cm24.phase=PNFT_PUBLISH;return PNFT_OK;
}
int pnft_cm24_disarm(struct pnns_cm24_lease *l){
    if(!normal()||!lease(l)||pnft_cm24.owner!=l->task||!pnft_cm24.active||pnft_cm24.result||
       (pnft_cm24.phase!=PNFT_ARMED&&pnft_cm24.phase!=PNFT_PUBLISH)||pnft_cm24.descriptor!=-1)return PNFT_CONTEXT;
    pnft_cm24.active=0;pnft_cm24.phase=PNFT_DONE;return PNFT_OK;
}
static int covers(const char *path,uint32_t ancestors){
    if(same(path,(const char *)pnft_cm24.canonical))return 1;
    if(!ancestors)return 0;
    uint32_t n=length(path),total=length((const char *)pnft_cm24.canonical);
    if(!n||n>=total||n>=256u)return 0;
    if(n!=1u&&pnft_cm24.canonical[n]!='\\')return 0;
    char prefix[256];for(uint32_t i=0;i<n;i++)prefix[i]=pnft_cm24.canonical[i];prefix[n]=0;
    return same(path,prefix);
}
static int canonical(const char *path,uint32_t strip,char *out,uint32_t site,uint32_t offset,uint32_t ancestors){
    int rc=FN(int (*)(const char *,uint32_t,char *),PNG_REL_CANONICAL)(path,strip,out);
    if(rc||!pnft_cm24.active)return rc;
    ++pnft_cm24.canonical_calls;
    /* These are the final original normalized buffers of the held REL drive;
     * another mount/drive never inherits this one temporary-path filter. */
    if((uint32_t)(uintptr_t)out!=pnft_cm24.drive+offset||!covers(out,ancestors))return rc;
    uint32_t task=current();
    if(normal()&&task==pnft_cm24.owner&&!pnft_cm24.result){
        uint32_t phase=pnft_cm24.phase;
        if(phase==PNFT_HELD){
            ++pnft_cm24.identity_checks;
            if(!bound()){++pnft_cm24.identity_failures;pnft_cm24.result=PNFT_IDENTITY;}
        }
        if(!pnft_cm24.result&&(phase==PNFT_ARMED||phase==PNFT_HELD||phase==PNFT_PUBLISH)){
            ++pnft_cm24.owner_passes;return rc;
        }
    }
    ++pnft_cm24.rejected;pnft_cm24.last_entry=site;pnft_cm24.last_task=task;pnft_cm24.last_cpsr=cpsr();
    /* Original callers already check nonzero canonicalization status and take
     * their native drive-release/error path. Never wait while holding drive. */
    return -3023;
}
int pnft_cm24_canonical_open(const char *p,uint32_t f,char *o){return canonical(p,f,o,PNG_REL_OPEN_SITE,0x1cu,0);}
int pnft_cm24_canonical_delete(const char *p,uint32_t f,char *o){return canonical(p,f,o,PNG_REL_DELETE_SITE,0x1cu,0);}
int pnft_cm24_canonical_rename_source(const char *p,uint32_t f,char *o){return canonical(p,f,o,PNG_REL_RENAME_SOURCE_SITE,0x1cu,1);}
int pnft_cm24_canonical_rename_target(const char *p,uint32_t f,char *o){return canonical(p,f,o,PNG_REL_RENAME_TARGET_SITE,0x11cu,1);}

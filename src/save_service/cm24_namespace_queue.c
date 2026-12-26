/* SPDX-License-Identifier: MIT */
#include "pn_guest_lifecycle64.h"
#include "cm24_namespace_queue.h"
#define VFS PNGL_VFS
#define CURRENT PNGL_CURRENT
#define FN(type,a) ((type)(uintptr_t)(a))
volatile struct pnq_cm24_state pnq_cm24;
extern int32_t pnq_cm24_original_list_obtain(void),pnq_cm24_original_list_release(void);
extern int32_t pnq_cm24_original_vfs_obtain(uint32_t),pnq_cm24_original_vfs_release(uint32_t);
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static uint32_t cpsr(void){uint32_t a;__asm__ volatile("mrs %0,cpsr":"=r"(a));return a;}
static int task(uint32_t a){return !(a&3u)&&a>=0x10000000u&&a<(PN_GUEST_RAM_END-0x60u)&&
    word(a+12)==0x5441534bu&&!*(volatile uint8_t *)(uintptr_t)(a+0x5a);}
static int ordinary(uint32_t status){return ((status&31u)==0x13u||(status&31u)==0x1fu)&&!(status&0xc0u);}
static int sem_held(uint32_t a){
    /* Waiters are allowed: the native semaphore, not this record, queues them. */
    return word(a+12)==0x53454d41u&&word(a+24)==0u&&
        (!!word(a+32)==!!word(a+36));
}
__attribute__((noinline,noreturn)) void pnq_cm24_terminal(void){
    uint32_t status=cpsr()|0xc0u;__asm__ volatile("msr cpsr_c,%0"::"r"(status):"memory");
    for(;;)__asm__ volatile("nop");
}
static void fault(uint32_t reason,uint32_t entry,uint32_t index) __attribute__((noreturn));
static void fault(uint32_t reason,uint32_t entry,uint32_t index){
    pnq_cm24.fault=reason;pnq_cm24.entry=entry;pnq_cm24.index=index;
    pnq_cm24.cpsr=cpsr();pnq_cm24.current=word(CURRENT);
    if(pnq_cm24.lease)((struct pnns_cm24_lease *)(uintptr_t)pnq_cm24.lease)->release_fault=1;
    pnq_cm24_terminal();
}
static int owner(uint32_t entry,uint32_t index){
    if(!pnq_cm24.active)return 0;
    uint32_t current=word(CURRENT);
    /* IRQ can still expose the interrupted TASK pointer. Never interpret that
     * as recursion. Unknown exception clients stop this experimental module;
     * they are not silently allowed through a failed raw semaphore obtain. */
    if(!ordinary(cpsr())||!task(current))fault(1,entry,index);
    if(current!=pnq_cm24.owner)return 2;
    if(pnq_cm24.fault||*(volatile uint8_t *)(uintptr_t)(current+0x1b))fault(2,entry,index);
    ++pnq_cm24.owner_passes;return 1;
}
static void foreign_begin(uint32_t entry){
    ++pnq_cm24.foreign_waits;pnq_cm24.last_foreign_task=word(CURRENT);
    pnq_cm24.last_foreign_entry=entry;
}
static int32_t foreign_end(int32_t rc){
    ++pnq_cm24.foreign_completed;pnq_cm24.last_foreign_status=rc;return rc;
}
int32_t pnq_cm24_list_obtain(void){
    int kind=owner(PNGL_LIST_TAKE,8);
    if(kind!=1){
        if(kind==2)foreign_begin(PNGL_LIST_TAKE);
        int32_t rc=pnq_cm24_original_list_obtain();return kind==2?foreign_end(rc):rc;
    }
    if(word(PNGL_LIST_MUTEX)!=pnq_cm24.list_mutex||word(pnq_cm24.list_mutex+12)!=1u||
       !sem_held(pnq_cm24.list_mutex+16)||!pnq_cm24.list_depth||pnq_cm24.list_depth>=32u)
        fault(3,PNGL_LIST_TAKE,8);
    ++pnq_cm24.list_depth;return 1;
}
int32_t pnq_cm24_list_release(void){
    int kind=owner(PNGL_LIST_RELEASE,8);
    if(kind==2)fault(7,PNGL_LIST_RELEASE,8);
    if(!kind)return pnq_cm24_original_list_release();
    if(pnq_cm24.list_depth<=1u)fault(4,PNGL_LIST_RELEASE,8);
    --pnq_cm24.list_depth;return 1;
}
int32_t pnq_cm24_vfs_obtain(uint32_t index){
    int kind=owner(PNGL_VFS_TAKE,index);
    if(kind!=1){
        if(kind==2)foreign_begin(PNGL_VFS_TAKE);
        int32_t rc=pnq_cm24_original_vfs_obtain(index);return kind==2?foreign_end(rc):rc;
    }
    if(index>=8u||!(pnq_cm24.vfs_mask&(1u<<index))||!sem_held(VFS+40u*index)||
       !pnq_cm24.vfs_depth[index]||pnq_cm24.vfs_depth[index]>=32u)fault(5,PNGL_VFS_TAKE,index);
    ++pnq_cm24.vfs_depth[index];return 0;
}
int32_t pnq_cm24_vfs_release(uint32_t index){
    int kind=owner(PNGL_VFS_RELEASE,index);
    if(kind==2)fault(7,PNGL_VFS_RELEASE,index);
    if(!kind)return pnq_cm24_original_vfs_release(index);
    if(index>=8u||pnq_cm24.vfs_depth[index]<=1u)fault(6,PNGL_VFS_RELEASE,index);
    --pnq_cm24.vfs_depth[index];return 0;
}
static int control(struct pnns_cm24_lease *l){
    return l&&word(CURRENT)==l->task&&word(PNGL_EXECUTE)==l->task&&task(l->task)&&
        !*(volatile uint8_t *)(uintptr_t)(l->task+0x1b)&&(cpsr()&0xc0u)==0xc0u&&
        !word(PNGL_PROTECT)&&!word((PNGL_PROTECT+4u))&&word(PNG_SCHEDULER_BUSY)!=1u;
}
int32_t pnq_cm24_take_vfs(struct pnns_cm24_lease *l){
    if(!control(l)||pnq_cm24.active||pnq_cm24.owner||pnq_cm24.vfs_mask||pnq_cm24.fault)return PNNS_CONTEXT;
    pnq_cm24.owner=l->task;pnq_cm24.lease=(uint32_t)(uintptr_t)l;
    for(uint32_t i=0;i<8u;i++){
        uint32_t a=VFS+40u*i;
        if(word(a+12)!=0x53454d41u||word(a+24)!=1u||word(a+32)||word(a+36))return PNNS_BUSY;
        /* Zero suspend is explicit even after the masked idle check. */
        int32_t rc=FN(int32_t (*)(uint32_t,uint32_t),PNGL_SEM_TAKE)(a,0);
        l->native_status=rc;if(rc)return PNNS_NATIVE;
        pnq_cm24.vfs_mask|=1u<<i;pnq_cm24.vfs_depth[i]=1;++pnq_cm24.physical_obtains;
        if(!sem_held(a))return PNNS_NATIVE;
    }
    return PNNS_OK;
}
int32_t pnq_cm24_activate(struct pnns_cm24_lease *l){
    if(!control(l)||pnq_cm24.owner!=l->task||pnq_cm24.lease!=(uint32_t)(uintptr_t)l||
       pnq_cm24.active||pnq_cm24.fault||pnq_cm24.vfs_mask!=255u||!l->list_acquired||
       word(l->list_mutex+12)!=1u||!sem_held(l->list_mutex+16))return PNNS_IDENTITY;
    pnq_cm24.list_mutex=l->list_mutex;pnq_cm24.list_depth=1;pnq_cm24.active=1;return PNNS_OK;
}
int32_t pnq_cm24_validate(struct pnns_cm24_lease *l){
    if(!control(l)||!pnq_cm24.active||pnq_cm24.fault||pnq_cm24.owner!=l->task||
       pnq_cm24.lease!=(uint32_t)(uintptr_t)l||pnq_cm24.list_mutex!=l->list_mutex||
       pnq_cm24.list_depth!=1u||pnq_cm24.vfs_mask!=255u||!l->list_acquired||
       word(l->list_mutex+12)!=1u||!sem_held(l->list_mutex+16))return PNNS_IDENTITY;
    for(uint32_t i=0;i<8u;i++)if(pnq_cm24.vfs_depth[i]!=1u||!sem_held(VFS+40u*i))return PNNS_IDENTITY;
    return PNNS_OK;
}
int32_t pnq_cm24_deactivate(struct pnns_cm24_lease *l){
    int32_t rc=pnq_cm24_validate(l);if(rc)return rc;
    pnq_cm24.active=0;pnq_cm24.list_depth=0;pnq_cm24.list_mutex=0;return PNNS_OK;
}
int32_t pnq_cm24_drop_vfs(struct pnns_cm24_lease *l){
    if(!pnq_cm24.owner)return PNNS_OK;
    if(!control(l)||pnq_cm24.active||pnq_cm24.owner!=l->task||pnq_cm24.fault)return PNNS_RELEASE;
    for(uint32_t i=8;i;i--){uint32_t j=i-1u;
        if(!(pnq_cm24.vfs_mask&(1u<<j)))continue;
        if(pnq_cm24.vfs_depth[j]!=1u||!sem_held(VFS+40u*j))return PNNS_RELEASE;
        int32_t rc=pnq_cm24_original_vfs_release(j);l->native_status=rc;if(rc)return PNNS_RELEASE;
        pnq_cm24.vfs_mask&=~(1u<<j);pnq_cm24.vfs_depth[j]=0;++pnq_cm24.physical_releases;
    }
    pnq_cm24.owner=0;pnq_cm24.lease=0;return PNNS_OK;
}

/* SPDX-License-Identifier: MIT */
#include "../../save_service/pn_guest_64.h"
#include "cx64_fs_sync.h"
#define FN(type,address) ((type)(uintptr_t)(address))

static uint32_t word(uint32_t address) { return *(volatile uint32_t *)(uintptr_t)address; }
static uint16_t half(uint32_t address) { return *(volatile uint16_t *)(uintptr_t)address; }
static int ram(uint32_t address,uint32_t bytes) {
    return !(address&3u) && address>=0x10000000u && address<=0x14000000u-bytes;
}

int32_t pnfs_cx64_sync(struct pnfs_cx64_receipt *r) {
    uint32_t cpsr;
    if(!r) return PNFS_CONTEXT;
    for(uint32_t i=0;i<sizeof(*r)/sizeof(uint32_t);++i)
        ((volatile uint32_t *)r)[i]=0;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    /* Native lock operations may sleep. Never call from IRQ/FIQ, an exception
     * handler, or an IRQ-masked context that cannot complete native I/O. */
    if(((cpsr&31u)!=0x13u && (cpsr&31u)!=0x1fu) || (cpsr&0xc0u))
        return r->result=PNFS_CONTEXT;
    r->task=FN(uint32_t (*)(void),PNG_CURRENT_TASK)();
    if(!ram(r->task,16)) return r->result=PNFS_CONTEXT;
    r->lock_status=FN(int32_t (*)(uint32_t),0x1049aeec)(2);
    if(r->lock_status) return r->result=PNFS_VFS_LOCK;

    r->mount=FN(uint32_t (*)(int32_t),0x1049abe8)(0);
    if(!ram(r->mount,40) || !(word(r->mount+12)&1u) || word(r->mount+16)!=1u ||
       half(r->mount+20)!=0u) { r->result=PNFS_MOUNT; goto vfs_release; }
    uint32_t ops=word(r->mount);
    if(!ram(ops,0x3c) || word(ops)!=0x104ca93cu || word(ops+4)!=0x104caa24u ||
       word(ops+8)!=0x104caac8u || word(ops+0x38)!=0x104cbb24u) {
        r->result=PNFS_DRIVER; goto vfs_release;
    }
    r->handle=half(r->mount+22);
    /* Expand the original guarded lookup instead of calling104e9400: its
     * implementation discards the list-mutex release status. We must check
     * that status before committing or publishing a document. */
    r->list_lock=FN(int32_t (*)(void),0x104e9240)();
    if(r->list_lock!=1) { r->result=PNFS_DRIVE_LOCK; goto vfs_release; }
    r->drive=FN(uint32_t (*)(uint16_t),0x104e9a00)((uint16_t)r->handle);
    if(!ram(r->drive,0x224)) r->result=PNFS_DRIVE_STATE;
    else {
        r->drive_lock=FN(int32_t (*)(uint32_t),0x104e94ac)(r->drive);
        if(r->drive_lock!=1) r->result=PNFS_DRIVE_LOCK;
    }
    r->list_release=FN(int32_t (*)(void),0x104e9268)();
    if(r->list_release!=1) {
        r->release_fault=1;
        if(!r->result) r->result=PNFS_DRIVE_RELEASE;
    }
    if(r->drive_lock!=1) goto vfs_release;
    if(r->result) goto drive_release;
    r->volume=word(r->drive+8);
    if(!ram(r->volume,0x70) || half(r->drive+0x21c)!=r->handle || word(r->drive+0x220)!=1u) {
        r->result=PNFS_DRIVE_STATE; goto drive_release;
    }
    r->commit_called=1;
    r->commit_status=FN(int32_t (*)(uint32_t,uint32_t),0x104cfa5c)(r->drive,0);
    if(r->commit_status) r->result=PNFS_COMMIT;
drive_release:
    r->drive_release=FN(int32_t (*)(uint32_t),0x104e95bc)(r->drive);
    if(r->drive_release!=1) {
        r->release_fault=1;
        if(!r->result) r->result=PNFS_DRIVE_RELEASE;
    }
vfs_release:
    r->vfs_release=FN(int32_t (*)(uint32_t),0x1049aed8)(2);
    if(r->vfs_release) {
        r->release_fault=1;
        if(!r->result) r->result=PNFS_VFS_RELEASE;
    }
    return r->result;
}

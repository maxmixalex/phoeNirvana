/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_cycle.h"
#include "rel31_file_service.h"

static int32_t failed(struct pnst_rel31_cycle *c,int32_t error,int32_t result) {
    c->last_error=error; c->last_native_result=result; c->active=0; return -1;
}
static int32_t check_lease(struct pnst_rel31_cycle *c) {
    int32_t result=c->lease(c->lease_owner,c->epoch);
    return result ? failed(c,PNST_STATE,result):0;
}
void pnst_rel31_cycle_revoke(struct pnst_rel31_cycle *c) { if (c) c->active=0; }
uint32_t pnst_rel31_cycle_bytes(void) { return (uint32_t)sizeof(struct pnst_rel31_cycle); }
int32_t pnst_rel31_cycle_configure(struct pnst_rel31_cycle *c,
    const struct pnst_rel31_lifecycle *native,const char *path,uint32_t epoch,
    pnst_rel31_lease_fn lease,void *lease_owner,int32_t (*lower_sync)(void *),void *lower_owner) {
    uint32_t length;
    if (!c || !native || !native->close || !native->unmount || !native->mount ||
        !native->open_existing || !path || !epoch || !lease || !lower_sync) return PNST_INVALID;
    if (c->active || (c->epoch && epoch<=c->epoch)) return PNST_STATE;
    for (length=0;length<PNST_REL31_PATH_BYTES && path[length];++length) {}
    if (!length || length==PNST_REL31_PATH_BYTES) return PNST_INVALID;
    if (lease(lease_owner,epoch)) return PNST_STATE;
    /* Path may already refer to c->path during deliberate fresh-epoch rebuild. */
    for (uint32_t i=0;i<=length;++i) c->path[i]=path[i];
    c->native=native; c->lower_sync=lower_sync; c->lower_owner=lower_owner;
    c->lease=lease; c->lease_owner=lease_owner; c->epoch=epoch;
    c->phase=PNST_REL31_IDLE; c->commits=0; c->last_error=0; c->last_native_result=0;
    c->active=1; return PNST_OK;
}
int32_t pnst_rel31_cycle_commit(void *opaque,int32_t *fd) {
    struct pnst_rel31_cycle *c=opaque; int32_t result,old;
    if (!c || !fd || !c->active || c->phase!=PNST_REL31_IDLE || *fd<0) return -1;
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_CLOSING; old=*fd; *fd=-1;
    result=c->native->close(old);
    if (result) return failed(c,PNST_IO,result);
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_UNMOUNTING;
    result=c->native->unmount();
    if (result) return failed(c,PNST_IO,result);
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_LOWER_SYNC;
    result=c->lower_sync(c->lower_owner);
    if (result) return failed(c,PNST_IO,result);
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_MOUNTING;
    result=c->native->mount();
    if (result) return failed(c,PNST_IO,result);
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_REOPENING;
    result=c->native->open_existing(c->path);
    if (result>=0) *fd=result;
    if (result<0) return failed(c,PNST_IO,result);
    if (check_lease(c)) return -1;
    c->phase=PNST_REL31_IDLE;
    if (c->commits!=0xffffffffu) ++c->commits;
    return 0;
}
static int32_t pinned_close(int32_t fd) {
    typedef int32_t (*original_fn)(int32_t);
    return ((original_fn)(uintptr_t)PNSC_REL31_CLOSE)(fd);
}
static int32_t pinned_unmount(void) {
    typedef int32_t (*original_fn)(uint16_t);
    return ((original_fn)(uintptr_t)PNSC_REL31_UNMOUNT)(0);
}
static int32_t pinned_mount(void) {
    typedef int32_t (*original_fn)(uint16_t,uint16_t);
    return ((original_fn)(uintptr_t)PNSC_REL31_MOUNT)(0,0);
}
static int32_t pinned_open(const char *path) {
    typedef int32_t (*original_fn)(uint16_t,const char *,uint16_t,uint16_t);
    return ((original_fn)(uintptr_t)PNSC_REL31_OPEN)(0,path,2,0x100);
}
const struct pnst_rel31_lifecycle *pnst_rel31_pinned_lifecycle(void) {
    static const struct pnst_rel31_lifecycle native={pinned_close,pinned_unmount,pinned_mount,pinned_open};
    return &native;
}

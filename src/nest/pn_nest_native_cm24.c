/* SPDX-License-Identifier: MIT
 * Optional exact CM24 callers. These are ordinary file services, not a VM or
 * replacement filesystem. Root/build integration must map/link this module,
 * both resident Nest ops and the matched versioned launcher context together.
 * No real-device qualification or strong lower barrier is asserted here. */
#include "../save_service/pn_guest_ui64.h"
#include "../save_service/pn_guest_lifecycle64.h"
#include "../save_service/pn_guest_64.h"
#include "pn_nest_native_cm24.h"
#include "pn_nest_cm24.h"
#include "pn_nest_handoff.h"
#include "pn_nest_retained.h"
#include "pn_nest_tree.h"
#include "pn_nest_sha256.h"
#include "pn_nest_rel31.h"
#include "pn_nest_stock31_protocol.h"
#include "pn_nest_capacity.h"
#include "../lifecycle/cm24_fs_sync.h"
#include "../lifecycle/cm24_log_pause.h"
#include "../si3_runtime/gateway.h"
#include "../native_app/pn_ndless_resource.h"
#include "../native_app/pn_ndless_sync.h"
#include "../native_app/pn_ndless_boot.h"
#define FN(type,address) ((type)(uintptr_t)(address))
#define BUDGET 128u
#define NATIVE_ARM __attribute__((target("arm")))
extern int pnsg_nest_exchange(uint32_t,void *,uint32_t);
extern volatile uint32_t pnsi_sectors;
struct pnnest_native_report pnnest_native_cm24;
struct pnnest_stage_report pnnest_stage_cm24;
const uint32_t pnnest_retained_layout[3]={PNNEST_RETAINED_ADDRESS,PNNEST_RETAINED_BYTES,PNNEST_RETAINED_EPOCH};
static struct pnnest_cm24_copy inbound;
/* Source and destination gateways are strictly synchronous and mutually
 * exclusive under active_lease. Preserve needed reply fields in caller locals
 * before the next exchange; the one existing wire buffer serves both ABIs. */
static union {struct pnnest_rel31_request source;struct pnns_request destination;} wire;
#define input (wire.source)
#define output (wire.destination)
static struct pnfs_cm24_receipt sync_receipt;
static struct pnns_cm24_lease *active_lease;
/* Enumeration closes its original cursor before any file callback. Reuse
 * those inactive path bytes, the walker's leaf, and the synchronous wire's
 * payload rather than keeping additional permanent buffers. */
#define guest_cursor inbound.directory_cursor
#define guest_path inbound.temporary
#define leaf tree.name
static char guest_root[PNNEST_CM24_QUEUE_BYTES],guest_pattern[256];
static uint32_t source_bytes;
static struct pnnest_tree tree;
static char tree_top[256],tree_stage[256],tree_target[256];
static const char *source_name;
static uint32_t tree_direction,tree_serial,tree_recovery;
static uint32_t recovery_request;
static void (*home_notice)(void);
/* All three values are bounded (boolean, route0..2, completion flag).
 * Reuse their alignment slack for the four-byte optional-extension phase. */
static uint8_t status_visible;
static uint8_t active_route,legacy_completed;
static int tree_transfer(uint32_t,const char *);
static int guest_mkdir(const char *);
static int setup_kind(void *,const char *,uint32_t *);
static int capacity_gate(uint32_t,uint32_t,uint32_t,uint32_t);
static int destination(uint32_t);
static int joined(const char *,const char *,char *,uint32_t);
static int poll(void *);
static void zero(void *,uint32_t);
static void copy(void *,const void *,uint32_t);
__attribute__((noreturn)) static void storage_stop(int);
static int host_phase(void *unused,uint32_t phase,const uint8_t digest[32]){
    int rc=poll(0);if(rc)return rc;
    zero(&output,sizeof(output));copy(output.data,digest,32);
    return destination(phase==PNNEST_READY?(unused?PNNS_IN_RESTART_READY:PNNS_IN_READY):PNNS_IN_PUBLISHED);
}
static const struct pnnest_handoff *handoff(void) {
    return &((const struct pnnest_retained *)(uintptr_t)PNNEST_RETAINED_ADDRESS)->handoff;
}
static int guest_absent(void *unused,const char *path) {
    uint32_t kind;(void)unused;int rc=setup_kind(0,path,&kind);
    return rc==PNNEST_ABSENT?0:rc?rc:PNNEST_CONFLICT;
}
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static int dot_entry(const char *s){return s[0]=='.'&&(!s[1]||(s[1]=='.'&&!s[2]));}
static int admitted_leaf(const char *s) {
    if(!pnnest_path_valid(s))return 0;
    for(uint32_t i=0;s[i];i++)if(s[i]=='/')return 0;
    return 1;
}
static void zero(void *v,uint32_t n){uint8_t *p=v;while(n--)*p++=0;}
static void copy(void *a,const void *b,uint32_t n){uint8_t *p=a;const uint8_t *q=b;while(n--)*p++=*q++;}
static int held(void *unused) {
    (void)unused;struct pnns_cm24_lease *l=active_lease;
    if(!l||!l->active||l->release_fault||l->teardown_transferred||!l->task||
       l->task!=word(PNGL_CURRENT)||l->task!=word(PNGL_EXECUTE)||
       l->task!=FN(uint32_t (*)(void),PNG_CURRENT_TASK)()||
       !l->mount||!l->drive||!l->table)return PNNEST_BUSY;
    return 0;
}
#ifdef PN_NEST_BOOT_PROGRESS
extern void pnna_tick(void);
static NATIVE_ARM __attribute__((noinline)) void boot_progress(void) {
    /* Only foreground Nest boundaries call this after the synchronous
     * gateway has returned. Never enter the display module under the private
     * storage translation table. Its existing owner/LCD/error checks decide
     * whether any pixels may change; after Home this is a guarded no-op. */
    uint32_t control,ttbr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(ttbr));
    if((control&1u) && (ttbr&0xffffc000u)==0xa4004000u)pnna_tick();
}
#else
static void boot_progress(void) {}
#endif
static int poll(void *unused) {
    (void)unused;int rc=held(0);if(rc)return rc;
    /* Preemption is disabled by the actual lease. Reuse the same original
     * watchdog feed as boot recovery; no clock/scheduler/power fiction. */
    FN(void (*)(void),PNGL_WATCHDOG_POLL)();
#ifdef PN_NEST_POWER_ADAPTER
    extern int pnnest_cm24_power_poll(void);
    rc=pnnest_cm24_power_poll();
    if(!rc)boot_progress();
    return rc;
#else
    /* No qualified battery reader is a known limitation, not a normal sample. */
    return PNNEST_LOW_BATTERY;
#endif
}
static int sync_guest(void *unused){
    (void)unused;int rc=pnfs_cm24_sync(&sync_receipt);
    if(!rc&&!held(0))boot_progress();
    return rc;
}
static int host_read(void *unused,const char *name,uint32_t offset,void *data,uint32_t n,uint32_t *got) {
    (void)unused;if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
    input.operation=PNNEST_REL31_READ;input.sequence=++pnnest_native_cm24.source_sequence;
    input.cursor=0;input.offset=offset;input.bytes=n;input.expected_size=source_bytes;
    const char *path=source_name?source_name:name;
    copy(input.path,path,length(path)+1);
    int rc=held(0);if(rc)return rc;
    rc=pnsg_nest_exchange(7,&input,sizeof(input));if(rc)return rc;
    rc=held(0);if(rc)return rc;
    if(input.status)return input.status;
    if(input.returned>n)return PNNEST_CORRUPT;
    boot_progress();
    copy(data,input.data,input.returned);*got=input.returned;return 0;
}
static int ndless_read(void *unused,uint32_t offset,void *data,uint32_t n,uint32_t *got){
    (void)unused;if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
    zero(&input,sizeof(input));input.operation=PNNEST_REL31_READ;
    input.sequence=++pnnest_native_cm24.source_sequence;input.offset=offset;
    input.bytes=n;input.expected_size=PNND_RESOURCE_BYTES;
    int rc=held(0);if(rc)return rc;
    rc=pnsg_nest_exchange(PNND_READ_OPERATION,&input,sizeof(input));if(rc)return rc;
    rc=held(0);if(rc)return rc;
    if(input.status)return input.status;
    if(input.returned>n)return PNNEST_CORRUPT;
    copy(data,input.data,input.returned);*got=input.returned;boot_progress();return 0;
}
static int ndless_prepare(void *unused,const char *directory){
    (void)unused;int rc=capacity_gate(PNNEST_INBOUND,PNND_RESOURCE_BYTES,3,1);if(rc)return rc;
    uint32_t kind;rc=setup_kind(0,directory,&kind);
    if(!rc)return kind==PNNEST_DIRECTORY?0:PNNEST_CONFLICT;
    if(rc!=PNNEST_ABSENT)return rc;
    rc=poll(0);if(rc)return rc;rc=guest_mkdir(directory);if(rc)return rc;
    rc=setup_kind(0,directory,&kind);if(rc||kind!=PNNEST_DIRECTORY)return PNNEST_IO;
    return sync_guest(0);
}
static int ndless_sync(void){
    if(pnnd_boot_phase!=PNND_UNCHECKED)return 0;
    pnnd_boot_phase=PNND_DISABLED;
    int rc=joined(pnnest_cm24_documents(),"ndless",tree_stage,CM24_CANONICAL_PATH_MAX_BYTES);
    if(rc)return rc;
    uint32_t kind;rc=setup_kind(0,tree_stage,&kind);
    if(!rc&&kind!=PNNEST_DIRECTORY)return 0;
    if(rc&&rc!=PNNEST_ABSENT)return rc;
    const struct pnnd_sync_api api={&cm24_native_file_api,ndless_read,poll,held,ndless_prepare,sync_guest};
    static const struct pnsv_fingerprint expected={PNND_RESOURCE_BYTES,PNND_RESOURCE_SHA256};
    rc=pnnd_sync_resource(&api,0,tree_stage,input.data,&expected);
    if(rc==PNNEST_OK){pnnd_boot_phase=PNND_READY;return 0;}
    /* Optional-file/admission failures never activate an old guest copy.
     * An uncertain I/O/lease/publication failure retains the stop policy. */
    return rc==PNNEST_ABSENT||rc==PNNEST_CONFLICT||rc==PNNEST_LOW_BATTERY||
        rc==PNNEST_CANCELLED||rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY||
        rc==PNNEST_LIMIT||rc==PNNEST_UNSUPPORTED?0:rc;
}
static int inbound_run(void) {
    struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent,host_phase};uint32_t cursor=0;
    const char *documents=pnnest_cm24_documents();
    if(!documents||length(documents)==256)return PNNEST_UNSUPPORTED;
    for(uint32_t count=0;count<BUDGET;count++) {
        if(pnnest_native_cm24.visited>=BUDGET)return PNNEST_LIMIT;
        if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
        zero(&input,sizeof(input));input.operation=PNNEST_REL31_LIST;
        input.sequence=++pnnest_native_cm24.source_sequence;input.cursor=cursor;
        int rc=held(0);if(rc)return rc;
        rc=pnsg_nest_exchange(7,&input,sizeof(input));if(rc)return rc;
        rc=held(0);if(rc)return rc;
        if(input.status==PNNEST_ABSENT)return pnnest_native_cm24.pending?PNNEST_PENDING_DURABILITY:0;
        if(input.status)return input.status;
        if(input.next_cursor<=cursor)return PNNEST_CORRUPT;
        cursor=input.next_cursor;
        if(dot_entry(input.path))continue;
        ++pnnest_native_cm24.visited;
        if(input.kind==PNNEST_DIRECTORY&&admitted_leaf(input.path)) {
            copy(leaf,input.path,length(input.path)+1);rc=tree_transfer(PNNEST_INBOUND,leaf);
            if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
            if(rc==PNNEST_UNSUPPORTED){++pnnest_native_cm24.skipped;continue;}
            if(!rc){++pnnest_native_cm24.copied;--cursor;continue;}
            if(rc!=PNNEST_PENDING_DURABILITY)return rc;
            if(output.state==PNNS_PENDING)++pnnest_native_cm24.recovery_pending;
            else ++pnnest_native_cm24.copied;
            ++pnnest_native_cm24.pending;continue;
        }
        if(input.kind!=PNNEST_REGULAR||!admitted_leaf(input.path)) {
            ++pnnest_native_cm24.skipped;continue;
        }
        if(length(handoff()->launcher_queue)+length(input.path)>=256){++pnnest_native_cm24.skipped;continue;}
        copy(leaf,input.path,length(input.path)+1);source_bytes=input.size;source_name=0;
        rc=capacity_gate(PNNEST_INBOUND,recovery_request?0:source_bytes,recovery_request?0:1,0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,leaf,length(leaf)+1);output.total=source_bytes;
        rc=destination(PNNS_IN_PROBE);
        uint32_t journal_phase=output.verified;
        int recovering=rc==PNNEST_PENDING_DURABILITY&&recovery_request==PNNEST_INBOUND;
        if(rc==PNNEST_PENDING_DURABILITY&&!recovering){++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;continue;}
        if(recovering){++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;}
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc&&!recovering)return rc;
        rc=joined(documents,leaf,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        int recopy=0;
        if(recovering){
            uint32_t kind=0;rc=setup_kind(0,guest_path,&kind);
            if(rc==PNNEST_ABSENT&&journal_phase>=1&&journal_phase<=2){
                rc=capacity_gate(PNNEST_INBOUND,source_bytes,1,0);recopy=!rc;
            }else if(rc==PNNEST_ABSENT||(!rc&&kind!=PNNEST_REGULAR))rc=PNNEST_CONFLICT;
        }
        else rc=guest_absent(0,guest_path);
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc)return rc;
        rc=poll(0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,leaf,length(leaf)+1);output.total=source_bytes;
        output.offset=(uint32_t)recopy;
        rc=destination(recovering?PNNS_IN_REOPEN:PNNS_IN_BEGIN);
        if(rc==PNNEST_PENDING_DURABILITY){if(!recovering){++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;}continue;}
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc)return rc;
        source.owner=(void *)(uintptr_t)recopy;
        if(recovering&&!recopy){
            rc=pnnest_cm24_compare_inbound(&inbound,&cm24_native_file_api,&source,documents,leaf,source_bytes);
            if(!rc)rc=sync_guest(0);
            if(!rc)rc=poll(0);
            if(!rc){zero(&output,sizeof(output));copy(output.data,inbound.digest,32);rc=destination(PNNS_IN_ADOPT);}
        }else{
            for(uint32_t attempt=0;attempt<16;attempt++){
                rc=pnnest_cm24_copy_inbound(&inbound,&cm24_native_file_api,&source,documents,
                    leaf,source_bytes,sync_guest,0);
                if(!recopy||rc!=PNNEST_CONFLICT||inbound.stage!=1)break;
            }
        }
        if(!rc)rc=poll(0);
        if(!rc){zero(&output,sizeof(output));copy(output.data,inbound.digest,32);rc=destination(PNNS_IN_REMOVE);}
        if(!rc){
            if(recovering){--pnnest_native_cm24.pending;--pnnest_native_cm24.recovery_pending;}
            ++pnnest_native_cm24.copied;++pnnest_native_cm24.moved;--cursor;continue;
        }
        if(rc==PNNEST_CONFLICT||rc==PNNEST_LOW_BATTERY||rc==PNNEST_CANCELLED){
            zero(&output,sizeof(output));int cancel=destination(PNNS_IN_CANCEL);
            if(cancel!=PNNEST_PENDING_DURABILITY)return cancel?cancel:PNNEST_CORRUPT;
            if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        }
        return rc;
    }
    return PNNEST_LIMIT;
}
NATIVE_ARM void pnnest_cm24_directory_event(uint32_t kind,int32_t status) {
    /* Pending inbound recovery must enumerate the complete published guest
     * tree as well. The same original lower observer is authoritative for
     * this readonly scan; a wrapper's -3024 alone is never EOF. */
    if(!pnnest_native_cm24.active||
       (pnnest_native_cm24.direction!=PNNEST_OUTBOUND&&tree_recovery!=3))return;
    if(held(0))return;
    ++pnnest_native_cm24.lower_calls;
    pnnest_native_cm24.lower_status=kind==pnnest_native_cm24.lower_expected?status:PNNEST_CORRUPT;
}
static int cursor_valid(void) {
    return guest_cursor[0x124/4]==active_lease->mount&&
        guest_cursor[0x12c/4]==word(active_lease->mount+0x1c)&&
        guest_cursor[0x128/4]>=0x10000000u&&guest_cursor[0x128/4]<=(PN_GUEST_RAM_END-0x368u)&&
        !(guest_cursor[0x128/4]&3u);
}
static int scan_status(int32_t native,uint32_t before) {
    if(pnnest_native_cm24.lower_calls!=before+1)return PNNEST_IO;
    if(!native)return !pnnest_native_cm24.lower_status&&cursor_valid()?0:PNNEST_IO;
    return native==-3024&&pnnest_native_cm24.lower_status==18?PNNEST_ABSENT:PNNEST_IO;
}
static int guest_next(uint32_t index,uint32_t *size,uint32_t *kind) {
    int rc=held(0);if(rc)return rc;
    uint32_t before=pnnest_native_cm24.lower_calls;
    zero(guest_cursor,sizeof(guest_cursor));pnnest_native_cm24.lower_expected=1;
    int32_t native=FN(int32_t (*)(void *,const char *),PNG_NU_GET_FIRST)(guest_cursor,guest_pattern);
    int opened=native==0;rc=held(0);if(rc)return rc;
    rc=scan_status(native,before);
    for(uint32_t i=0;!rc&&i<index;i++) {
        if((rc=held(0)))break;
        FN(void (*)(void),PNGL_WATCHDOG_POLL)();
        before=pnnest_native_cm24.lower_calls;pnnest_native_cm24.lower_expected=2;
        native=FN(int32_t (*)(void *),PNG_NU_GET_NEXT)(guest_cursor);
        rc=held(0);if(rc)break;
        rc=scan_status(native,before);
    }
    if(!rc) {
        const uint8_t *d=(const uint8_t *)guest_cursor;uint32_t n=length((const char *)d+13);
        if(!n||n==256)rc=PNNEST_CORRUPT;
        else {
            copy(leaf,d+13,n+1);*kind=(d[0x10d]&14)?PNNEST_OTHER:(d[0x10d]&16)?PNNEST_DIRECTORY:PNNEST_REGULAR;
            *size=d[0x120]|((uint32_t)d[0x121]<<8)|((uint32_t)d[0x122]<<16)|((uint32_t)d[0x123]<<24);
        }
    }
    if(opened) {
        int lease=held(0);if(lease)return lease;
        if(!cursor_valid())return PNNEST_IO;
        native=FN(int32_t (*)(void *),PNG_NU_DONE)(guest_cursor);
        lease=held(0);if(lease)return lease;
        if(native)rc=PNNEST_IO;
    }
    pnnest_native_cm24.lower_expected=0;return rc;
}
static int destination(uint32_t operation) {
    if(pnnest_native_cm24.target_sequence==UINT32_MAX)return PNNEST_LIMIT;
    output.operation=operation;output.sequence=++pnnest_native_cm24.target_sequence;
    int rc=held(0);if(rc)return rc;
    rc=pnsg_nest_exchange(8,&output,sizeof(output));if(rc)return rc;
    rc=held(0);if(rc)return rc;
    if(output.source_delete_allowed&&
       (output.source_delete_allowed!=1||output.state!=PNNS_COMPLETE||output.status||
        (operation!=PNNS_VERIFY&&operation!=PNNS_TREE_PUBLISH&&operation!=PNNS_TREE_ADOPT&&operation!=PNNS_STATUS)))return PNNEST_CORRUPT;
    if(output.status==PNNEST_NO_SPACE||output.status==PNNEST_NO_MEMORY)pnnest_native_cm24.admission_refused=1;
    if(!output.status)boot_progress();
    return output.status;
}
static int select_route(uint32_t route){
    zero(&output,sizeof output);output.offset=route;
    int rc=destination(PNNS_SELECT_ROUTE);
    if(!rc&&output.verified!=route)return PNNEST_CORRUPT;
    if(!rc)active_route=route;
    return rc;
}
static int cancel_destination(uint32_t operation) {
    output.offset=output.bytes=output.total=0;
    int rc=destination(operation);
    return rc==PNNEST_CANCELLED?0:rc<0?rc:PNNEST_IO;
}
static int admission_result(int rc) {
    if(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY)pnnest_native_cm24.admission_refused=1;
    return rc;
}
__attribute__((noinline)) static int soft_result(int rc) {
    return rc==0||rc==PNNEST_ABSENT||rc==PNNEST_PENDING_DURABILITY||rc==PNNEST_CONFLICT||
        rc==PNNEST_LIMIT||rc==PNNEST_CANCELLED||rc==PNNEST_LOW_BATTERY||
        (pnnest_native_cm24.admission_refused&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY));
}
static int guest_native_path(const char *path) {
    if(FN(int32_t (*)(void),PNGL_FILE_STATE)()!=0)return PNNEST_UNSUPPORTED;
    uint32_t n=length(path);if(!n||n>CM24_CANONICAL_PATH_MAX_BYTES||path[0]!='/')return PNNEST_LIMIT;
    guest_pattern[0]='A';guest_pattern[1]=':';
    for(uint32_t i=0;i<n;i++)guest_pattern[i+2]=path[i]=='/'?'\\':path[i];
    guest_pattern[n+2]=0;return 0;
}
static int capacity_identity(uint32_t sectors) {
    if(held(0)||!sectors||sectors>59008u||pnsi_sectors!=sectors||pnsg_config.sectors!=sectors||
       pnsg_config.magic!=0x33475350u||word(active_lease->mount)!=PNGL_A_OPS||
       active_lease->handle>65535u||
       *(volatile uint16_t *)(uintptr_t)(active_lease->mount+0x16)!=active_lease->handle||
       *(volatile uint16_t *)(uintptr_t)(active_lease->drive+0x21c)!=active_lease->handle||
       word(PNGL_A_OPS+23u*4u)!=PNGUI_DISK_SPACE||FN(int32_t (*)(void),PNGL_FILE_STATE)()!=0)return PNNEST_IO;
    return 0;
}
static int capacity_gate(uint32_t direction,uint32_t bytes,uint32_t files,uint32_t directories) {
    pnnest_native_cm24.admission_refused=0;
    uint32_t sectors=pnsi_sectors;int rc=capacity_identity(sectors);if(rc)return rc;
    rc=guest_native_path(pnnest_cm24_documents());if(rc)return rc;
    rc=pnnest_capacity_check((pnnest_capacity_api *)(uintptr_t)PNGUI_DISK_SPACE,(uint16_t)active_lease->handle,guest_pattern,sectors*2048u,
        direction==PNNEST_INBOUND?bytes:0,direction==PNNEST_INBOUND?files:0,direction==PNNEST_INBOUND?directories:0);
    int identity=capacity_identity(sectors);if(identity)return identity;
    if(rc)return admission_result(rc);
    /* The source layer has no new payload allocation. The independently
     * bound outer container already owns its fixed extent; its transaction
     * service retains its own journal/write admission. Query source geometry
     * without demanding a second copy's worth of free space. */
    zero(&output,sizeof(output));
    if(direction==PNNEST_OUTBOUND){output.offset=files;output.bytes=bytes;output.total=directories;}
    rc=destination(PNNS_CAPACITY);
    return admission_result(rc);
}
static int export_file(uint32_t bytes,const char *target_name,int in_tree) {
    const struct cm24_file_api *api=&cm24_native_file_api;struct cm24_nuc_stat before,after;
    int rc=poll(0);if(rc)return rc;
    /* Drain existing guest dirty cache before the resident destination guard
     * forbids container mutations. This is not a durability upgrade. */
    if(!in_tree){rc=capacity_gate(PNNEST_OUTBOUND,recovery_request?0:bytes,recovery_request?0:1,0);if(rc)return rc;
        rc=sync_guest(0);if(rc)return rc;rc=held(0);if(rc)return rc;}
    int32_t native=api->stat(guest_path,&before);rc=held(0);if(rc)return rc;
    if(native)return PNNEST_IO;
    if((before.mode&0xf000)!=0x8000u||before.bytes!=bytes)return PNNEST_CONFLICT;
    int32_t fd=api->open(guest_path,0x01u,0);rc=held(0);if(rc)return rc;
    if(fd<0)return PNNEST_IO;
    zero(&output,sizeof(output));copy(output.name,target_name,length(target_name)+1);output.total=bytes;
    rc=destination(PNNS_BEGIN);uint32_t recovering=!rc&&output.state==PNNS_COMPARING;
    int pending_recovery=rc==PNNEST_PENDING_DURABILITY&&recovery_request==PNNEST_OUTBOUND&&!in_tree;
    if(rc==PNNEST_PENDING_DURABILITY&&recovery_request==PNNEST_OUTBOUND&&!in_tree){
        ++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;
        output.offset=output.bytes=0;output.total=bytes;copy(output.name,target_name,length(target_name)+1);
        rc=destination(PNNS_REOPEN);recovering=!rc&&output.state==PNNS_COMPARING;
    }
    uint32_t opened=!rc,done=0;
    int refused_before_open=!opened&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY);
    while(!rc&&done<bytes) {
        rc=poll(0);if(rc)break;
        uint32_t n=bytes-done;if(n>1024)n=1024;
        native=api->read(fd,output.data,n);rc=held(0);if(rc)return rc;
        if(native!=(int32_t)n){rc=PNNEST_IO;break;}
        output.offset=done;output.bytes=n;output.total=0;rc=destination(PNNS_WRITE);done+=n;
    }
    uint8_t extra;
    if(!rc) {
        native=api->read(fd,&extra,1);rc=held(0);if(rc)return rc;
        if(native)rc=PNNEST_IO;
    }
    int lease=held(0);if(lease)return lease;
    native=api->close(fd);lease=held(0);if(lease)return lease;
    if(native)rc=PNNEST_IO;
    if(!rc) {
        native=api->stat(guest_path,&after);rc=held(0);if(rc)return rc;
        if(native)rc=PNNEST_IO;
        else if(before.dev!=after.dev||before.ino!=after.ino||before.mode!=after.mode||
                before.bytes!=after.bytes||before.mtime!=after.mtime||before.ctime!=after.ctime)rc=PNNEST_CONFLICT;
    }
    if(rc) {
        /* Only the destination's retained descriptor may close; no deletion.
         * Do not issue any more gateway operation after uncertain I/O. */
        if(opened&&(rc==PNNEST_CANCELLED||rc==PNNEST_LOW_BATTERY||rc==PNNEST_CONFLICT)) {
            int cancelled=cancel_destination(PNNS_CANCEL);if(cancelled)return cancelled;
        }
        if(refused_before_open&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY))admission_result(rc);
        return rc;
    }
    output.offset=output.bytes=output.total=0;
    do {rc=poll(0);if(rc)break;rc=destination(PNNS_VERIFY);}while(!rc&&output.state==PNNS_VERIFYING);
    if(!rc&&output.state!=(recovering?PNNS_COMPLETE:PNNS_SEALED))rc=PNNEST_CORRUPT;
    if(!rc&&!recovering)rc=destination(PNNS_PUBLISH);
    while(!rc&&output.state==PNNS_PUBLISHED_VERIFY){rc=poll(0);if(rc)break;rc=destination(PNNS_VERIFY);}
    /* A flat-file success must carry its completed deletion receipt. Without
     * it, returning success would rescan the same retained queue entry forever. */
    if(!rc&&!in_tree&&(output.state!=PNNS_COMPLETE||!output.source_delete_allowed))rc=PNNEST_CORRUPT;
    if(!rc&&output.source_delete_allowed&&!in_tree) {
        /* The descriptor was read under this SAME uninterrupted namespace
         * lease. No task/USB writer has run between its original identity,
         * complete source read, host readback/barrier and this comparison.
         * This is not a fingerprint-only deletion after a new boot. */
        rc=sync_guest(0);if(rc)return rc;
        rc=poll(0);if(rc)goto retained;
        native=api->stat(guest_path,&after);rc=held(0);if(rc)return rc;
        if(native||before.dev!=after.dev||before.ino!=after.ino||before.mode!=after.mode||
           before.bytes!=after.bytes||before.mtime!=after.mtime||before.ctime!=after.ctime)
            {rc=PNNEST_CONFLICT;goto retained;}
        rc=poll(0);if(rc)goto retained;
        native=api->unlink(guest_path);rc=held(0);if(rc)return rc;
        if(native)return PNNEST_IO;
        uint32_t kind=0;int absent=setup_kind(0,guest_path,&kind);
        if(absent!=PNNEST_ABSENT)return absent?absent:PNNEST_CORRUPT;
        rc=sync_guest(0);if(rc)return rc;
        ++pnnest_native_cm24.moved;
        rc=poll(0);if(rc)goto retained;
        zero(&output,sizeof(output));rc=destination(PNNS_FINISH);
        if(!rc&&pending_recovery){--pnnest_native_cm24.pending;--pnnest_native_cm24.recovery_pending;}
        return rc;
    }
retained:
    if(rc==PNNEST_CANCELLED||rc==PNNEST_LOW_BATTERY||rc==PNNEST_CONFLICT) {
        int cancel=cancel_destination(PNNS_CANCEL);if(cancel)return cancel;
    }
    return rc;
}
static int outbound_run(uint32_t route) {
    int rc=route==PNNS_ROUTE_CURRENT?pnnest_cm24_queue_path(pnnest_cm24_documents(),guest_root):
        pnnest_cm24_legacy_queue_path(pnnest_cm24_documents(),guest_root);
    if(rc)return rc;
    uint32_t n=length(guest_root);
    uint32_t queue_kind;rc=setup_kind(0,guest_root,&queue_kind);if(rc)return rc==PNNEST_ABSENT?0:rc;
    if(queue_kind!=PNNEST_DIRECTORY)return PNNEST_CONFLICT;
    /* The original current-drive getter and acquired lease pin mounted drive0.
     * This is the same native path conversion proven by boot recovery. */
    if(FN(int32_t (*)(void),PNGL_FILE_STATE)()!=0)return PNNEST_UNSUPPORTED;
    if(n+7>=256)return PNNEST_LIMIT;
    guest_pattern[0]='A';guest_pattern[1]=':';
    for(uint32_t i=0;i<n;i++)guest_pattern[i+2]=guest_root[i]=='/'?'\\':guest_root[i];
    copy(guest_pattern+n+2,"\\*.*",5);
    for(uint32_t count=0,i=0;count<BUDGET;count++) {
        if(pnnest_native_cm24.visited>=BUDGET)return PNNEST_LIMIT;
        /* Native capacity, attribute and sync operations reuse the bounded
         * path buffer. Rebuild the actual queue pattern for every scan. */
        guest_pattern[0]='A';guest_pattern[1]=':';
        for(uint32_t k=0;k<n;k++)guest_pattern[k+2]=guest_root[k]=='/'?'\\':guest_root[k];
        copy(guest_pattern+n+2,"\\*.*",5);
        uint32_t bytes=0,kind=0;int rc=guest_next(i,&bytes,&kind);
        if(rc==PNNEST_ABSENT)return pnnest_native_cm24.pending?PNNEST_PENDING_DURABILITY:0;
        if(rc)return rc;
        if(dot_entry(leaf)){++i;continue;}
        ++pnnest_native_cm24.visited;
        if(route==PNNS_ROUTE_LEGACY_SOURCE&&admitted_leaf(leaf)&&
           (kind==PNNEST_REGULAR||kind==PNNEST_DIRECTORY)){
            /* Existing legacy intents retain their old destination. Only an
             * untouched legacy queue item may start a Documents-root move.
             * A new candidate never silently adopts an old deletion grant. */
            rc=select_route(PNNS_ROUTE_LEGACY);if(rc)return rc;
            zero(&output,sizeof output);copy(output.name,leaf,length(leaf)+1);output.offset=kind;
            rc=destination(PNNS_OUT_PROBE);
            if(rc==PNNEST_PENDING_DURABILITY){
                if(recovery_request!=PNNEST_OUTBOUND){
                    ++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;++i;continue;
                }
            }else if(rc)return rc;
            else {rc=select_route(PNNS_ROUTE_LEGACY_SOURCE);if(rc)return rc;}
        }
        /* Both original filesystems have component evidence for strict UTF-8
         * and interior spaces. Tree transactions require separate ownership. */
        if(kind==PNNEST_DIRECTORY&&admitted_leaf(leaf)) {
            rc=tree_transfer(PNNEST_OUTBOUND,leaf);
            /* Restore even on a benign conflict/unsupported subtree. */
            guest_pattern[0]='A';guest_pattern[1]=':';
            for(uint32_t k=0;k<n;k++)guest_pattern[k+2]=guest_root[k]=='/'?'\\':guest_root[k];
            copy(guest_pattern+n+2,"\\*.*",5);
            if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;++i;continue;}
            if(rc==PNNEST_UNSUPPORTED){++pnnest_native_cm24.skipped;++i;continue;}
            if(!rc){++pnnest_native_cm24.copied;if(active_route==PNNS_ROUTE_LEGACY)legacy_completed=1;continue;}
            if(rc!=PNNEST_PENDING_DURABILITY)return rc;
            if(output.state==PNNS_PENDING)++pnnest_native_cm24.recovery_pending;
            else ++pnnest_native_cm24.copied;
            ++pnnest_native_cm24.pending;++i;continue;
        }
        if(kind!=PNNEST_REGULAR||!admitted_leaf(leaf)||bytes>PNNEST_MAX_FILE_BYTES) {
            ++pnnest_native_cm24.skipped;++i;continue;
        }
        uint32_t m=length(leaf);
        if(n+1+m>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_LIMIT;
        copy(guest_path,guest_root,n);guest_path[n]='/';copy(guest_path+n+1,leaf,m+1);
        rc=export_file(bytes,leaf,0);
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;++i;continue;}
        if(!rc){++pnnest_native_cm24.copied;if(active_route==PNNS_ROUTE_LEGACY)legacy_completed=1;continue;}
        if(rc!=PNNEST_PENDING_DURABILITY)return rc;
        if(output.state==PNNS_PENDING)++pnnest_native_cm24.recovery_pending;
        else ++pnnest_native_cm24.copied;
        ++pnnest_native_cm24.pending;++i;
    }
    return PNNEST_LIMIT;
}
static int joined(const char *root,const char *relative,char *out,uint32_t limit) {
    uint32_t n=length(root),m=length(relative);if(!n||n==256||m==256)return PNNEST_LIMIT;
    while(n>1&&root[n-1]=='/')--n;
    if(n+(n!=1)+m>limit)return PNNEST_LIMIT;
    copy(out,root,n);if(n!=1)out[n++]='/';copy(out+n,relative,m+1);return 0;
}
static int tree_poll(void *unused){
    (void)unused;int rc=held(0);
    if(!rc){FN(void (*)(void),PNGL_WATCHDOG_POLL)();boot_progress();}return rc;
}
static int tree_next(void *unused,const char *directory,uint32_t index,char *name,uint32_t *kind,uint32_t *bytes) {
    (void)unused;int rc=held(0);if(rc)return rc;
    if((tree_direction==PNNEST_INBOUND)!=(tree_recovery==3)) {
        if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
        zero(&input,sizeof(input));input.operation=PNNEST_REL31_LIST;
        input.sequence=++pnnest_native_cm24.source_sequence;input.cursor=index;
        copy(input.path,directory,length(directory)+1);
        rc=pnsg_nest_exchange(7,&input,sizeof(input));if(rc)return rc;
        rc=held(0);if(rc)return rc;if(input.status)return input.status;
        uint32_t n=length(directory),m=length(input.path);
        if(m<=n||input.path[n]!='/')return PNNEST_CORRUPT;
        for(uint32_t k=0;k<n;k++)if(input.path[k]!=directory[k])return PNNEST_CORRUPT;
        copy(name,input.path+n+1,m-n);*kind=input.kind;*bytes=input.size;return 0;
    }
    rc=joined(tree_recovery==3?pnnest_cm24_documents():guest_root,directory,guest_path,CM24_CANONICAL_PATH_MAX_BYTES-5);if(rc)return rc;
    uint32_t n=length(guest_path);guest_pattern[0]='A';guest_pattern[1]=':';
    for(uint32_t i=0;i<n;i++)guest_pattern[i+2]=guest_path[i]=='/'?'\\':guest_path[i];
    copy(guest_pattern+n+2,"\\*.*",5);
    rc=guest_next(index,bytes,kind);if(!rc)copy(name,leaf,length(leaf)+1);return rc;
}
static const char *tree_relative(const char *path){return path+length(tree_top)+1;}
static int tree_admit(void *unused,const char *path,uint32_t kind,uint32_t bytes) {
    (void)unused;(void)bytes;uint32_t n=length(path),root=length(tree_top);
    if(n<=root||path[root]!='/')return PNNEST_INVALID;
    if(tree_direction==PNNEST_OUTBOUND) {
        uint32_t host=length(handoff()->launcher_queue),relative=n-root-1;
        if(host==256||host+n>=256||host+30+relative>=256)return PNNEST_LIMIT;
        if(kind==PNNEST_REGULAR) {
            uint32_t parent=relative;const char *child=tree_relative(path);
            while(parent&&child[parent-1]!='/')--parent;
            if(host+30+parent+30>256)return PNNEST_LIMIT;
        }
        return joined(guest_root,path,guest_path,CM24_CANONICAL_PATH_MAX_BYTES-5);
    }
    uint32_t queue=length(handoff()->launcher_queue);
    if(queue+n+(kind==PNNEST_DIRECTORY?2u:0u)>=256)return PNNEST_LIMIT;
    int rc=joined(tree_stage,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
    if(kind==PNNEST_REGULAR) {
        uint32_t m=length(guest_path);while(m&&guest_path[m-1]!='/')--m;
        if(m+21>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_LIMIT;
    }
    return joined(tree_target,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
}
static int guest_mkdir(const char *path) {
    int rc=poll(0);if(rc)return rc;
    rc=guest_native_path(path);if(rc)return rc;
    int32_t native=FN(int32_t (*)(const char *),PNGUI_DISK_MKDIR)(guest_pattern);
    rc=held(0);if(rc)return rc;
    return !native?0:native==-3025?PNNEST_CONFLICT:PNNEST_IO;
}
static uint32_t setup_admitted;
static int setup_mkdir(void *unused,const char *path){
    (void)unused;if(!setup_admitted){int rc=capacity_gate(PNNEST_INBOUND,0,0,2);if(rc)return rc;setup_admitted=1;}
    return guest_mkdir(path);
}
static int setup_kind(void *unused,const char *path,uint32_t *kind) {
    (void)unused;int rc=held(0);if(rc)return rc;
    rc=guest_native_path(path);if(rc)return rc;uint8_t attributes=0;
    /* Original REL slot12 preserves mapped lower errors. POSIX stat/first
     * collapse some failures to ENOENT and cannot authorize a new write. */
    int32_t native=FN(int32_t (*)(uint8_t *,const char *),PNGUI_DISK_ATTRIBUTES)(&attributes,guest_pattern);
    rc=held(0);if(rc)return rc;
    if(native)return native==-3024?PNNEST_ABSENT:PNNEST_IO;
    *kind=(attributes&14)?PNNEST_OTHER:(attributes&16)?PNNEST_DIRECTORY:PNNEST_REGULAR;
    return 0;
}
static int prepare_guest_queue(void) {
    const struct pnnest_cm24_source guard={0,poll,held,0,0,0};uint32_t created=0;
    setup_admitted=0;
    int rc=pnnest_cm24_prepare_queue(&guard,pnnest_cm24_documents(),
        guest_root,setup_kind,setup_mkdir,sync_guest,0,&created);
    pnnest_native_cm24.setup_created+=created;pnnest_native_cm24.setup_result=rc;
    pnnest_native_cm24.setup_pending=rc==PNNEST_LOW_BATTERY||
        (pnnest_native_cm24.admission_refused&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY));
    return rc;
}
static int tree_directory(void *unused,const char *path) {
    (void)unused;int rc;
    if(tree_direction==PNNEST_INBOUND) {
        rc=poll(0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,path,length(path)+1);
        rc=destination(PNNS_IN_TREE_DIR);if(rc)return rc;
        rc=joined(tree_stage,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
        if(rc)return rc;
        if(tree_recovery==1){uint32_t kind;rc=setup_kind(0,guest_path,&kind);return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc?rc:kind==PNNEST_DIRECTORY?0:PNNEST_CONFLICT;}
        return guest_mkdir(guest_path);
    }
    rc=poll(0);if(rc)return rc;
    zero(&output,sizeof(output));copy(output.name,tree_relative(path),length(tree_relative(path))+1);
    return destination(PNNS_TREE_MKDIR);
}
static int tree_file(void *unused,const char *path,uint32_t bytes) {
    (void)unused;int rc;
    if(tree_direction==PNNEST_OUTBOUND) {
        rc=joined(guest_root,path,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        rc=export_file(bytes,tree_relative(path),1);
    } else {
        rc=poll(0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,path,length(path)+1);output.total=bytes;
        rc=destination(PNNS_IN_TREE_FILE);if(rc)return rc;
        rc=joined(tree_stage,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        if(tree_recovery==1){uint32_t kind;rc=setup_kind(0,guest_path,&kind);
            if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
            if(kind!=PNNEST_REGULAR)return PNNEST_CONFLICT;}
        uint32_t n=length(guest_path),slash=n;while(slash&&guest_path[slash-1]!='/')--slash;
        if(!slash)return PNNEST_INVALID;
        copy(leaf,guest_path+slash,n-slash+1);guest_path[slash-1]=0;
        source_name=path;source_bytes=bytes;
        struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent,0};
        rc=tree_recovery==1?pnnest_cm24_compare_inbound(&inbound,&cm24_native_file_api,&source,guest_path,leaf,bytes):
            pnnest_cm24_copy_inbound(&inbound,&cm24_native_file_api,&source,guest_path,leaf,bytes,sync_guest,0);
        if(rc==PNNEST_PENDING_DURABILITY||(tree_recovery==1&&!rc)){
            rc=poll(0);if(rc)return rc;
            zero(&output,sizeof(output));copy(output.data,inbound.digest,32);
            rc=destination(PNNS_IN_TREE_FILE_END);
        }
    }
    return rc==PNNEST_PENDING_DURABILITY?0:rc;
}
static int guest_prune(const char *relative,uint32_t kind,uint32_t bytes){
    int rc=poll(0);if(rc)return rc;
    rc=joined(guest_root,relative,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
    uint32_t found;rc=setup_kind(0,guest_path,&found);if(rc)return rc;
    if(found!=kind)return PNNEST_CONFLICT;
    struct cm24_nuc_stat st;int32_t native=cm24_native_file_api.stat(guest_path,&st);
    rc=held(0);if(rc)return rc;
    if(native||(st.mode&0xf000)!=(kind==PNNEST_DIRECTORY?0x4000u:0x8000u)||
       (kind==PNNEST_REGULAR&&st.bytes!=bytes))return PNNEST_CONFLICT;
    rc=poll(0);if(rc)return rc;
    if(kind==PNNEST_DIRECTORY){
        if(word(PNGL_A_OPS+16u*4u)!=PNGUI_DISK_RMDIR)return PNNEST_UNSUPPORTED;
        rc=guest_native_path(guest_path);if(rc)return rc;
        native=FN(int32_t (*)(const char*),PNGUI_DISK_RMDIR)(guest_pattern);
    }else native=cm24_native_file_api.unlink(guest_path);
    rc=held(0);if(rc)return rc;if(native)return PNNEST_IO;
    rc=setup_kind(0,guest_path,&found);if(rc!=PNNEST_ABSENT)return rc?rc:PNNEST_CORRUPT;
    return sync_guest(0);
}
static int guest_prune_file(void*o,const char*p,uint32_t n){(void)o;return guest_prune(p,PNNEST_REGULAR,n);}
static int guest_prune_directory(void*o,const char*p){(void)o;return guest_prune(p,PNNEST_DIRECTORY,0);}
static int host_prune(const char*path,uint32_t kind,uint32_t bytes){
    int rc=poll(0);if(rc)return rc;
    zero(&output,sizeof(output));copy(output.name,path,length(path)+1);output.offset=kind;output.total=bytes;
    return destination(PNNS_IN_TREE_DELETE);
}
static int host_prune_file(void*o,const char*p,uint32_t n){(void)o;return host_prune(p,1,n);}
static int host_prune_directory(void*o,const char*p){(void)o;return host_prune(p,2,0);}
static int tree_hash_item(void*owner,const char*path,uint32_t kind,uint32_t bytes){
    int rc=poll(0);if(rc)return rc;
    if(kind==PNNEST_REGULAR){
        struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent,0};
        if(tree_direction==PNNEST_INBOUND){
            rc=joined(pnnest_cm24_documents(),path,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
            if(!rc)rc=pnnest_cm24_read_digest(&inbound,&cm24_native_file_api,&source,guest_path,bytes);
        }else{
            source_name=path;source_bytes=bytes;
            rc=pnnest_cm24_read_digest(&inbound,0,&source,path,bytes);
        }
        if(rc)return rc;
    }
    uint8_t marker=(uint8_t)kind;const char*relative=tree_direction==PNNEST_INBOUND?path:tree_relative(path);
    update(owner,&marker,1);update(owner,(const uint8_t*)relative,length(relative)+1);
    if(kind==PNNEST_REGULAR)update(owner,inbound.digest,32);
    return 0;
}
static int tree_hash_file(void*o,const char*p,uint32_t n){return tree_hash_item(o,p,1,n);}
static int tree_hash_directory(void*o,const char*p){return tree_hash_item(o,p,2,0);}
static int tree_verify_target(uint32_t direction,uint32_t entries,uint32_t bytes,const uint8_t expected[32]){
    static const struct pnnest_tree_ops target={tree_next,poll,tree_admit,tree_hash_directory,tree_hash_file};
    tree_direction=direction;
    if(direction==PNNEST_INBOUND){
        int rc=joined(pnnest_cm24_documents(),tree_top,tree_target,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        uint32_t kind;rc=setup_kind(0,tree_target,&kind);
        if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
        if(kind!=PNNEST_DIRECTORY)return PNNEST_CONFLICT;
        copy(tree_stage,tree_target,length(tree_target)+1);
    }
    struct sha hash;start(&hash);tree_recovery=3;
    int rc=pnnest_tree_walk(&tree,&target,&hash,tree_top,1);tree_recovery=1;
    uint8_t actual[32];if(!rc)finish(&hash,actual);
    if(!rc&&(tree.entries!=entries||tree.bytes!=bytes))rc=PNNEST_CONFLICT;
    if(!rc)for(uint32_t i=0;i<32;i++)if(actual[i]!=expected[i]){rc=PNNEST_CONFLICT;break;}
    return rc;
}
static int tree_transfer(uint32_t direction,const char *name) {
    static const struct pnnest_tree_ops ops={tree_next,tree_poll,tree_admit,tree_directory,tree_file};
    static const struct pnnest_tree_ops prune={tree_next,poll,tree_admit,guest_prune_directory,guest_prune_file};
    static const struct pnnest_tree_ops host_prune_ops={tree_next,poll,tree_admit,host_prune_directory,host_prune_file};
    if(!admitted_leaf(name)||tree_serial==UINT32_MAX)return PNNEST_LIMIT;
    copy(tree_top,name,length(name)+1);tree_direction=direction;tree_recovery=0;source_name=0;
    struct cm24_nuc_stat source_before,source_after;
    if(direction==PNNEST_OUTBOUND){
        int rc=joined(guest_root,tree_top,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        int32_t native=cm24_native_file_api.stat(guest_path,&source_before);rc=held(0);if(rc)return rc;
        if(native||(source_before.mode&0xf000u)!=0x4000u)return PNNEST_CONFLICT;
    }else{
        int rc=joined(pnnest_cm24_documents(),tree_top,tree_target,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        copy(tree_stage,tree_target,length(tree_target)+1);
    }
    int rc=pnnest_tree_walk(&tree,&ops,0,tree_top,0);if(rc)return rc;
    if(pnnest_native_cm24.visited>BUDGET||tree.entries-1>BUDGET-pnnest_native_cm24.visited)return PNNEST_LIMIT;
    pnnest_native_cm24.visited+=tree.entries-1;
    uint8_t inventory[32],published_digest[32];copy(inventory,tree.inventory,32);
    uint32_t entries=tree.entries,bytes=tree.bytes,files=tree.files,dirs=tree.directories,published=0;
    rc=poll(0);if(rc)return rc;
    zero(&output,sizeof(output));copy(output.name,tree_top,length(tree_top)+1);output.offset=direction;
    rc=destination(PNNS_TREE_INSPECT);
    int recovering=rc==PNNEST_PENDING_DURABILITY;
    if(recovering){
        if(recovery_request!=direction)return rc;
        ++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;
        uint32_t phase=output.verified,oldbytes=output.total,oldentries=output.bytes,kind=output.completed;
        copy(published_digest,output.data,32);
        if(direction==PNNEST_INBOUND){rc=setup_kind(0,tree_target,&kind);if(rc==PNNEST_ABSENT){rc=0;kind=0;}}
        else rc=0;
        if(rc)return rc;
        if(kind==PNNEST_DIRECTORY&&phase>=2){
            /* Full destination inventory and bytes must match the immutable
             * intent. A remaining source subset alone cannot prove this. */
            rc=tree_verify_target(direction,oldentries,oldbytes,published_digest);
            if(rc)return rc;
        }else if(!kind&&phase>=1&&phase<=2&&entries==oldentries&&bytes==oldbytes)tree_recovery=2;
        else return PNNEST_CONFLICT;
    }else if(rc)return rc;
    rc=capacity_gate(direction,tree_recovery==1?0:bytes,tree_recovery==1?0:files,tree_recovery==1?0:dirs);if(rc)return rc;
    if(direction==PNNEST_INBOUND){
        if(tree_recovery!=1){
            rc=guest_absent(0,tree_target);if(rc)return rc;
        }
        zero(&output,sizeof(output));copy(output.name,tree_top,length(tree_top)+1);
        output.total=bytes;output.offset=entries;output.bytes=tree_recovery==2;
        rc=destination(recovering?PNNS_IN_TREE_REOPEN:PNNS_IN_TREE_BEGIN);if(rc)return rc;
        if(tree_recovery!=1){
            for(uint32_t attempt=0;;attempt++){
                char temporary[25]=".pnnest-dir-00000000.tmp";static const char hex[]="0123456789abcdef";
                if(tree_serial==UINT32_MAX)return PNNEST_LIMIT;
                ++tree_serial;for(uint32_t i=0;i<8;i++)temporary[12+i]=hex[(tree_serial>>(28-4*i))&15];
                rc=joined(pnnest_cm24_documents(),temporary,tree_stage,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
                rc=guest_mkdir(tree_stage);if(!rc)break;
                if(rc!=PNNEST_CONFLICT||!recovering||attempt==15)return rc;
            }
        }
    }else{
        rc=sync_guest(0);if(rc)return rc;rc=held(0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,tree_top,length(tree_top)+1);
        output.total=entries-1;output.offset=bytes;output.bytes=files;
        rc=destination(recovering?PNNS_TREE_REOPEN:PNNS_TREE_BEGIN);if(rc)return admission_result(rc);
    }
    rc=pnnest_tree_walk(&tree,&ops,0,tree_top,1);
    if(!rc)for(uint32_t i=0;i<32;i++)if(inventory[i]!=tree.inventory[i]){rc=PNNEST_CONFLICT;break;}
    if(!rc&&entries!=tree.entries)rc=PNNEST_CONFLICT;
    if(!rc)rc=poll(0);
    if(rc)goto retained_tree;
    zero(&output,sizeof(output));
    if(tree_recovery==1)copy(output.data,published_digest,32);
    if(direction==PNNEST_OUTBOUND){
        rc=destination(tree_recovery==1?PNNS_TREE_ADOPT:PNNS_TREE_PUBLISH);
        published=output.state==PNNS_COMPLETE;
        if(!rc&&!output.source_delete_allowed)rc=PNNEST_PENDING_DURABILITY;
    }else{
        rc=destination(PNNS_IN_TREE_READY);
        if(!rc&&tree_recovery!=1){
            copy(published_digest,output.data,32);rc=poll(0);
            if(!rc)rc=guest_absent(0,tree_target);
            if(!rc){int32_t native=cm24_native_file_api.rename(tree_stage,tree_target);rc=held(0);
                if(!rc&&native){int32_t*error=cm24_native_file_api.errno_addr();rc=error&&*error==17?PNNEST_CONFLICT:PNNEST_IO;}}
            if(!rc)rc=sync_guest(0);
            if(!rc)rc=poll(0);
            if(!rc){zero(&output,sizeof(output));copy(output.data,published_digest,32);rc=destination(PNNS_IN_TREE_PUBLISHED);}
        }
    }
    if(rc)goto retained_tree;
    rc=sync_guest(0);if(rc)return rc;
    rc=pnnest_tree_walk(&tree,&ops,0,tree_top,0);
    if(!rc&&tree.entries!=entries)rc=PNNEST_CONFLICT;
    if(!rc)for(uint32_t i=0;i<32;i++)if(inventory[i]!=tree.inventory[i]){rc=PNNEST_CONFLICT;break;}
    if(!rc&&direction==PNNEST_OUTBOUND){
        rc=joined(guest_root,tree_top,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
        if(!rc){int32_t native=cm24_native_file_api.stat(guest_path,&source_after);rc=held(0);
            if(!rc&&(native||source_before.dev!=source_after.dev||source_before.ino!=source_after.ino||
               source_before.mode!=source_after.mode||source_before.mtime!=source_after.mtime||source_before.ctime!=source_after.ctime))rc=PNNEST_CONFLICT;}
    }
    if(!rc)rc=pnnest_tree_prune(&tree,direction==PNNEST_INBOUND?&host_prune_ops:&prune,0,tree_top);
    if(!rc){zero(&output,sizeof(output));rc=poll(0);if(!rc)rc=destination(direction==PNNEST_INBOUND?PNNS_IN_TREE_FINISH:PNNS_FINISH);}
    if(!rc){
        ++pnnest_native_cm24.moved;
        if(recovering){--pnnest_native_cm24.pending;--pnnest_native_cm24.recovery_pending;}
        return 0;
    }
retained_tree:
    if(rc==PNNEST_LOW_BATTERY||rc==PNNEST_CANCELLED||rc==PNNEST_CONFLICT||rc==PNNEST_UNSUPPORTED||rc==PNNEST_LIMIT||
       (pnnest_native_cm24.admission_refused&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY))){
        zero(&output,sizeof(output));
        int cancelled=direction==PNNEST_INBOUND?destination(PNNS_IN_CANCEL):
            cancel_destination(published?PNNS_CANCEL:PNNS_TREE_CANCEL);
        if(direction==PNNEST_INBOUND&&cancelled==PNNEST_PENDING_DURABILITY)cancelled=0;
        if(cancelled)return cancelled;
    }
    return rc;
}
static int pending_cleanup(uint32_t direction){
    /* Source enumeration cannot discover an interrupted cleanup after its
     * final source entry was removed. Inspect only private, strictly named
     * records in the captured Launcher parent, using the same live lease. */
    uint32_t cursor=0;
    for(uint32_t count=0;count<PNNEST_REL31_ENUM_LIMIT;count++){
        if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
        zero(&input,sizeof(input));input.operation=PNNEST_REL31_JOURNALS;
        input.sequence=++pnnest_native_cm24.source_sequence;input.cursor=cursor;
        int rc=poll(0);if(rc)return rc;
        rc=pnsg_nest_exchange(7,&input,sizeof(input));if(rc)return rc;
        rc=held(0);if(rc)return rc;
        if(input.status==PNNEST_ABSENT)return pnnest_native_cm24.pending?PNNEST_PENDING_DURABILITY:0;
        if(input.status)return input.status;
        if(input.next_cursor<=cursor)return PNNEST_CORRUPT;
        cursor=input.next_cursor;
        if(length(input.path)!=80)return PNNEST_CORRUPT;
        if(input.kind!=PNNEST_REGULAR||input.path[8]!=(char)('0'+direction)||
           (input.path[75]!='0'&&input.path[75]!='3'))continue;
        copy(leaf,input.path,length(input.path)+1);
        zero(&output,sizeof(output));copy(output.name,leaf,length(leaf)+1);output.offset=direction;
        rc=destination(PNNS_PENDING_INSPECT);
        if(!rc||rc==PNNEST_ABSENT)continue;
        if(rc!=PNNEST_PENDING_DURABILITY){if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;++pnnest_native_cm24.pending;continue;}return rc;}
        uint32_t kind=output.offset,bytes=output.total,entries=output.bytes,phase=output.verified;
        if(!admitted_leaf(output.name))return PNNEST_CORRUPT;
        uint8_t digest[32];copy(digest,output.data,32);copy(tree_top,output.name,length(output.name)+1);
        if(direction==PNNEST_OUTBOUND){
            rc=joined(guest_root,tree_top,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
            uint32_t found;rc=setup_kind(0,guest_path,&found);
            if(!rc)continue;
            if(rc!=PNNEST_ABSENT)return rc;
        }
        ++pnnest_native_cm24.pending;++pnnest_native_cm24.recovery_pending;pnnest_native_cm24.notice_pending=1;
        if(recovery_request!=direction)continue;
        if(phase<3){++pnnest_native_cm24.conflicts;continue;}
        if(kind==PNNEST_DIRECTORY)rc=tree_verify_target(direction,entries,bytes,digest);
        else if(kind==PNNEST_REGULAR){
            struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent,0};
            source_name=tree_top;source_bytes=bytes;
            if(direction==PNNEST_INBOUND){
                rc=joined(pnnest_cm24_documents(),tree_top,guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
                uint32_t found;if(!rc)rc=setup_kind(0,guest_path,&found);
                if(rc==PNNEST_ABSENT||(!rc&&found!=PNNEST_REGULAR))rc=PNNEST_CONFLICT;
                if(!rc)rc=pnnest_cm24_read_digest(&inbound,&cm24_native_file_api,&source,guest_path,bytes);
            }else rc=pnnest_cm24_read_digest(&inbound,0,&source,tree_top,bytes);
            if(!rc)for(uint32_t i=0;i<32;i++)if(digest[i]!=inbound.digest[i]){rc=PNNEST_CONFLICT;break;}
        }else rc=PNNEST_CORRUPT;
        if(!rc)rc=poll(0);
        if(!rc){
            zero(&output,sizeof(output));copy(output.name,tree_top,length(tree_top)+1);
            output.offset=direction;copy(output.data,digest,32);rc=destination(PNNS_PENDING_FINISH);
        }
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc)return rc;
        --pnnest_native_cm24.pending;--pnnest_native_cm24.recovery_pending;
        if(direction==PNNEST_OUTBOUND&&active_route==PNNS_ROUTE_LEGACY)legacy_completed=1;
        cursor=0;
    }
    return PNNEST_LIMIT;
}
static int run(struct pnns_cm24_lease *lease,uint32_t direction) {
    if(pnnest_native_cm24.active)return PNNEST_BUSY;
    if(!pnnest_retained_valid((const struct pnnest_retained *)(uintptr_t)PNNEST_RETAINED_ADDRESS,
                             pnsg_config.epoch))
        return PNNEST_UNSUPPORTED;
    active_lease=lease;if(held(0)){active_lease=0;return PNNEST_BUSY;}
#ifdef PN_NEST_SHARED_BUFFER
    inbound.buffer=input.data;
#endif
    pnnest_native_cm24.active=1;pnnest_native_cm24.direction=direction;
    pnnest_native_cm24.visited=pnnest_native_cm24.copied=pnnest_native_cm24.conflicts=0;
    pnnest_native_cm24.skipped=pnnest_native_cm24.pending=0;
    pnnest_native_cm24.moved=pnnest_native_cm24.recovery_pending=0;
    pnnest_native_cm24.admission_refused=0;
    legacy_completed=0;
    int rc=select_route(direction==PNNEST_INBOUND?PNNS_ROUTE_LEGACY:PNNS_ROUTE_CURRENT);
    if(!rc&&direction==PNNEST_INBOUND)rc=ndless_sync();
    if(!rc)rc=prepare_guest_queue();
    if(!rc)rc=direction==PNNEST_INBOUND?inbound_run():outbound_run(PNNS_ROUTE_CURRENT);
    if(direction==PNNEST_OUTBOUND&&(!rc||rc==PNNEST_PENDING_DURABILITY||rc==PNNEST_CONFLICT))
        rc=outbound_run(PNNS_ROUTE_LEGACY_SOURCE);
    if(direction==PNNEST_INBOUND&&rc&&soft_result(rc)) {
        /* A benign stop may occur after starting a directory intent but
         * before its first file. Drop only this lease's live pin/scope; the
         * durable journal and every unremoved source remain for recovery. */
        zero(&output,sizeof(output));int cancel=destination(PNNS_IN_CANCEL);
        if(cancel!=PNNEST_PENDING_DURABILITY)rc=cancel?cancel:PNNEST_CORRUPT;
    }
    if(!rc||rc==PNNEST_PENDING_DURABILITY||rc==PNNEST_CONFLICT){
        if(direction==PNNEST_INBOUND)rc=pending_cleanup(direction);
        else for(uint32_t pass=0;pass<3;pass++){
            uint32_t route=pass==2?PNNS_ROUTE_LEGACY:pass+1;
            rc=select_route(route);if(rc)break;
            rc=route==PNNS_ROUTE_CURRENT?pnnest_cm24_queue_path(pnnest_cm24_documents(),guest_root):
                pnnest_cm24_legacy_queue_path(pnnest_cm24_documents(),guest_root);
            if(!rc)rc=pending_cleanup(direction);
            if(rc&&rc!=PNNEST_PENDING_DURABILITY&&rc!=PNNEST_CONFLICT)break;
        }
    }
    pnnest_native_cm24.result=rc;
    pnnest_native_cm24.notice_pending=pnnest_native_cm24.pending||pnnest_native_cm24.conflicts||
        pnnest_native_cm24.skipped||legacy_completed||(rc&&rc!=PNNEST_ABSENT);
    pnnest_native_cm24.active=0;active_lease=0;return rc;
}
NATIVE_ARM int pnnest_cm24_after_mount(struct pnns_cm24_lease *lease){return run(lease,PNNEST_INBOUND);}
NATIVE_ARM int pnnest_cm24_startup_result(int result) {
    return !pnnest_native_cm24.active&&!active_lease&&
        pnnest_native_cm24.direction==PNNEST_INBOUND&&pnnest_native_cm24.result==result&&soft_result(result);
}
NATIVE_ARM int pnnest_cm24_before_return(struct pnns_cm24_lease *lease) {
    active_lease=lease;int rc=held(0);active_lease=0;
    if(rc||!pnnest_native_cm24.return_ready)return PNNEST_BUSY;
    pnnest_native_cm24.return_ready=0;return 0;
}
static void append(uint16_t*out,uint32_t*at,const uint16_t*wide,const char*ascii){
    uint16_t c;
    while((c=wide?*wide++:(uint8_t)*ascii++)&&*at<191)out[(*at)++]=c;
    out[*at]=0;
}
const uint16_t*pnnest_cm24_english(uint16_t out[192],const char*ascii){
    uint32_t at=0;append(out,&at,0,ascii);return out;
}
static void show_status(void *parent) {
    if(pnnest_native_cm24.active||active_lease||status_visible||!pnnest_native_cm24.notice_pending)return;
    const char *language=FN(const char *(*)(void),PNGUI_LANGUAGE)();
    int zh=language&&language[0]=='z'&&language[1]=='h';uint16_t body[192];uint32_t at=0;body[0]=0;
    /* Success is visible in the files' new location. A partial cleanup may
     * leave both a complete target and only part of its source tree; never
     * promise that every source remains or describe it as a failed copy. */
    if(legacy_completed)
        append(body,&at,zh?u"旧版传输已完成。返回原厂后，请将发送文件夹中的文件移到其他位置，以免下次重新导入。":0,
            "A legacy transfer finished. After returning, move its files out of the original send folder before launching again.");
    else if(pnnest_native_cm24.result==PNNEST_LOW_BATTERY)
        append(body,&at,zh?u"电量不足或无法读取电量。传输已暂停。":0,"Battery is low or unavailable. Transfer paused.");
    else if(pnnest_native_cm24.result==PNNEST_NO_SPACE)
        append(body,&at,zh?u"空间不足。传输已暂停。":0,"Not enough storage space. Transfer paused.");
    else if(pnnest_native_cm24.result==PNNEST_NO_MEMORY)
        append(body,&at,zh?u"内存不足。传输已暂停。":0,"Not enough memory. Transfer paused.");
    else if(pnnest_native_cm24.setup_result==PNNEST_CONFLICT)
        append(body,&at,zh?u"Nest 文件夹无法建立：已存在同名文件。":0,"Cannot create the Nest folder: this name is already in use.");
    else if(pnnest_native_cm24.result==PNNEST_IO)
        append(body,&at,zh?u"无法读写文件。传输已停止。":0,"Cannot read or write a file. Transfer stopped.");
    else if(pnnest_native_cm24.result==PNNEST_CORRUPT)
        append(body,&at,zh?u"文件校验失败。传输已停止。":0,"A file could not be verified. Transfer stopped.");
    else if(pnnest_native_cm24.result==PNNEST_LIMIT)
        append(body,&at,zh?u"部分文件名过长或文件太多。请分批传输。":0,"Some names are too long, or there are too many files. Transfer them in smaller groups.");
    else if(pnnest_native_cm24.conflicts)
        append(body,&at,zh?u"已存在同名文件，或文件已改变。未覆盖。":0,"A name is already in use, or a file changed. Nothing was overwritten.");
    else if(pnnest_native_cm24.skipped)
        append(body,&at,zh?u"部分文件无法传输。请检查 Nest。":0,"Some files could not be transferred. Check Nest.");
    else if(!pnnest_native_cm24.pending&&
            (!pnnest_native_cm24.result||pnnest_native_cm24.result==PNNEST_ABSENT)) {
        pnnest_native_cm24.notice_pending=0;return;
    }
    else append(body,&at,zh?u"传输未完成。":0,"Transfer is incomplete.");
    if(pnnest_native_cm24.pending)
        append(body,&at,zh?u" 请检查 Nest 和目标位置。确认目标中的文件完整后，再手动清理 Nest 中的副本。":0," Make sure the destination copy is complete before deleting from Nest.");
    else if(pnnest_native_cm24.conflicts||pnnest_native_cm24.skipped)
        append(body,&at,zh?u" 未移交的文件仍在 Nest 中。":0," Files that were not moved remain in Nest.");
    static const char id[]="DLG PHOE - Nest status";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    /* Native modal dispatch is reentrant. Consume once before entering it,
     * otherwise a nested menu rebuild can show the same notice again. */
    pnnest_native_cm24.notice_pending=0;
    status_visible=1;
    FN(void (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),PNG_SHOW_DIALOG_BOX2)
        (parent,u"Nest",body,config);
    status_visible=0;
}
/* Exact original logger initialization calls its all-component level setter
 * before it creates queues or enables producers. Retain that setter, then use
 * the original component API to apply the same narrow INFO policy from boot.
 * This wrapper has no Nest/session state, storage calls or allocated memory. */
NATIVE_ARM void pnnest_cm24_log_levels(uint32_t levels) {
    FN(void (*)(uint32_t),PNGUI_LOG_MASK)(levels);
    FN(void (*)(uint32_t,uint32_t),PNGUI_LOG_LEVEL)(6u,2u);
}
/* Exact WS_IO_StreamListen log call, after its error-name lookup. The original
 * caller keeps its listener in r4 and the canonical error-name argument at
 * sp+8. DestroyStream sets listener+8 to 2 before joining this thread; running
 * listeners use 3. Only an already-closing listener reporting the exact -4
 * disconnect name changes from ERROR to INFO. Unexpected disconnects while
 * running, other errors and all arguments/cleanup retain the original path.
 * The tail call restores the incoming stack, r12, lr and CPSR exactly. */
#define NEST_ASM_LITERAL_(x) #x
#define NEST_ASM_LITERAL(x) NEST_ASM_LITERAL_(x)
__attribute__((naked,noinline,target("arm"))) void pnnest_cm24_stream_log(void) {
    __asm__ volatile(
#if !defined(PN_GUEST_CAS) || PN_GUEST_CAS
        /* Only the CAS build has a mapped disconnect string. On non-CAS,
         * keep every original log argument and forward directly. */
        "push {r12, lr}\n"
        "mrs lr, cpsr\n"
        "push {lr}\n"
        "cmp r0, #1\n"
        "bne 1f\n"
        "ldr r12, [sp, #20]\n"
        "ldr lr, =0x10b1cfa8\n"
        "cmp r12, lr\n"
        "bne 1f\n"
        "ldr r12, [r4, #8]\n"
        "cmp r12, #2\n"
        "moveq r0, #3\n"
        "1: pop {lr}\n"
        "msr cpsr_fsxc, lr\n"
        "pop {r12, lr}\n"
#endif
        "ldr pc, =" NEST_ASM_LITERAL(PNG_LOG_SYSTEM_VAARG) "\n");
}
#undef NEST_ASM_LITERAL
#undef NEST_ASM_LITERAL_
/* Exact original main-loop first-UI callback.  The original initializer must
 * finish its document/Home selection and redraw before the pending startup
 * notice enters the modal dispatcher.  This is not called from the storage
 * recovery hook and never retries or mutates the queue.  The builder admits
 * only the one original callsite after the loop has set its first-UI flag. */
NATIVE_ARM void pnnest_cm24_home_ready(void) {
    FN(void (*)(void),PNGUI_HOME_ENTER)();
    /* Native component 6 emits informational connection traffic at level bit
     * 0x2. On the retained storage path its per-record log flush can delay
     * input long after an ordinary USB transfer. Use the initialized native
     * component-level API, which clears only these bits before enqueueing.
     * Error bit 0x1, all other components, log files and sync remain intact. */
    FN(void (*)(uint32_t,uint32_t),PNGUI_LOG_LEVEL)(6u,2u);
    if(!pnnest_native_cm24.active&&!active_lease&&home_notice){
        void (*notice)(void)=home_notice;home_notice=0;notice();
    }
    show_status(0);
    if(!pnnest_native_cm24.active&&!active_lease){
        int rc=pnapp_cm24_boot_ready();if(rc)storage_stop(rc);
    }
}
NATIVE_ARM int pnnest_cm24_set_home_notice(void (*notice)(void)){
    uint32_t address=(uint32_t)(uintptr_t)notice;
    if((address&3u)||address<0x116d2000u||address>=0x116d3000u||home_notice||
       pnnest_native_cm24.active||active_lease)return PNNEST_INVALID;
    home_notice=notice;return 0;
}
__attribute__((noreturn)) static void storage_stop(int result) {
    pnnest_native_cm24.result=result;
    /* An uncertain lease/storage failure cannot resume writable UI. Retain
     * receipts and the original interrupt state for the explicit stop path. */
    for(;;)FN(void (*)(void),PNGL_WATCHDOG_POLL)();
}
__attribute__((noinline)) static int stage_selection(const char *relative,uint32_t kind,uint32_t bytes) {
    if(pnnest_native_cm24.active||active_lease||
       FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)())return PNNEST_BUSY;
    if(!pnnest_path_valid(relative)||(kind!=PNNEST_REGULAR&&kind!=PNNEST_DIRECTORY))
        return PNNEST_INVALID;
    if(!pnnest_retained_valid((const struct pnnest_retained *)(uintptr_t)PNNEST_RETAINED_ADDRESS,
                             pnsg_config.epoch))return PNNEST_UNSUPPORTED;
    /* Move only the selected entry, within this mounted volume. The strict
     * relative path admission excludes nest and every descendant, so neither
     * the queue nor one of its ancestors can become its own child. */
    const char *name=relative;
    for(uint32_t i=0;relative[i];i++)if(relative[i]=='/')name=relative+i+1;
    int rc=joined(pnnest_cm24_documents(),relative,tree_stage,CM24_CANONICAL_PATH_MAX_BYTES);
    if(!rc)rc=pnnest_cm24_queue_path(pnnest_cm24_documents(),guest_root);
    if(!rc)rc=joined(guest_root,name,tree_target,CM24_CANONICAL_PATH_MAX_BYTES);
    if(rc)return rc;
    struct pnlog_cm24_receipt logger={0};struct pnns_cm24_lease lease={0};
    rc=pnlog_cm24_pause(&logger);if(rc)storage_stop(rc);
    rc=pnns_cm24_acquire(&lease);if(rc)storage_stop(rc);
    active_lease=&lease;pnnest_native_cm24.active=1;
    pnnest_native_cm24.admission_refused=0;
    ++pnnest_stage_cm24.attempts;pnnest_stage_cm24.renamed=0;
    pnnest_stage_cm24.kind=kind;pnnest_stage_cm24.bytes=bytes;
    const struct cm24_file_api *api=&cm24_native_file_api;
    struct cm24_nuc_stat before,after;uint32_t found=0;
    rc=poll(0);
    if(!rc)rc=setup_kind(0,tree_stage,&found);
    if(rc==PNNEST_ABSENT||(!rc&&found!=kind))rc=PNNEST_CONFLICT;
    if(!rc) {
        int32_t native=api->stat(tree_stage,&before);rc=held(0);
        if(!rc&&native)rc=PNNEST_IO;
        if(!rc&&((before.mode&0xf000u)!=(kind==PNNEST_DIRECTORY?0x4000u:0x8000u)||
           (kind==PNNEST_REGULAR&&before.bytes!=bytes)))rc=PNNEST_CONFLICT;
    }
    /* Metadata admission retains the same reserve used for directory setup.
     * This does not allocate a second payload or alter the stock clipboard. */
    if(!rc)rc=capacity_gate(PNNEST_INBOUND,0,1,1);
    if(!rc)rc=prepare_guest_queue();
    if(!rc)rc=guest_absent(0,tree_target);
    if(!rc)rc=sync_guest(0);
    if(!rc)rc=poll(0);
    if(!rc) {
        /* Exact original rename is no-replace. The preflight is an error
         * distinction, not a substitute for its collision protection. */
        int32_t native=api->rename(tree_stage,tree_target);rc=held(0);
        if(!rc&&native) {
            int32_t *error=api->errno_addr();
            rc=error&&*error==17?PNNEST_CONFLICT:PNNEST_IO;
        }
        if(!rc)pnnest_stage_cm24.renamed=1;
    }
    if(!rc)rc=sync_guest(0);
    if(!rc)rc=setup_kind(0,tree_target,&found);
    if(!rc&&found!=kind)rc=PNNEST_CORRUPT;
    if(!rc) {
        int32_t native=api->stat(tree_target,&after);rc=held(0);
        if(!rc&&(native||before.dev!=after.dev||before.mode!=after.mode||
           (kind==PNNEST_REGULAR&&before.bytes!=after.bytes)))rc=PNNEST_CORRUPT;
    }
    if(!rc) {
        int absent=setup_kind(0,tree_stage,&found);
        rc=absent==PNNEST_ABSENT?0:absent?absent:PNNEST_CORRUPT;
    }
    pnnest_stage_cm24.result=rc;
    if(pnnest_stage_cm24.renamed&&rc)storage_stop(rc);
    if(!soft_result(rc))storage_stop(rc);
    pnnest_native_cm24.active=0;active_lease=0;
    int release=pnns_cm24_release(&lease);if(release)storage_stop(release);
    release=pnlog_cm24_resume(&logger);if(release)storage_stop(release);
    /* An acknowledged original-service move is not electrical durability
     * qualification and grants no permission to remove cross-volume sources. */
    return rc;
}
NATIVE_ARM int pnnest_cm24_stage_selection(const char*relative,uint32_t kind,uint32_t bytes){
    return stage_selection(relative,kind,bytes);
}
static int confirm_return_without_transfer(void *parent) {
    if(pnnest_native_cm24.active||active_lease)return 0;
    const char *language=FN(const char *(*)(void),PNGUI_LANGUAGE)();
    int zh=language&&language[0]=='z'&&language[1]=='h';
    static const char id[]="DLG PHOE - Nest return choice";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    uint16_t body[192];uint32_t at=0;body[0]=0;
    if(pnnest_native_cm24.result==PNNEST_LOW_BATTERY)
        append(body,&at,zh?u"电量不足或无法读取电量。":0,"Battery is low or unavailable. ");
    else if(pnnest_native_cm24.result==PNNEST_NO_SPACE)
        append(body,&at,zh?u"可用空间不足。":0,"Insufficient storage space. ");
    else append(body,&at,zh?u"可用内存不足。":0,"Insufficient memory. ");
    append(body,&at,zh?u"是否跳过剩余传输并返回原厂系统？":0,"Skip the remaining transfer and return to the original system?");
    int rc=FN(int32_t (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),PNGUI_CONFIRM)
        (parent,zh?u"Nest 传输已暂停":u"Nest transfer paused",body,config);
    pnnest_native_cm24.return_choice=rc;pnnest_native_cm24.notice_pending=0;
    return rc;
}
static void retry_queue_setup(void) {
    if(!pnnest_native_cm24.setup_pending||pnnest_native_cm24.active||active_lease||
       FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)())return;
    struct pnlog_cm24_receipt logger={0};struct pnns_cm24_lease lease={0};
    int rc=pnlog_cm24_pause(&logger);if(rc)storage_stop(rc);
    rc=pnns_cm24_acquire(&lease);if(rc)storage_stop(rc);
    active_lease=&lease;rc=held(0);if(rc)storage_stop(rc);
    pnnest_native_cm24.active=1;rc=prepare_guest_queue();
    if(rc&&rc!=PNNEST_LOW_BATTERY&&rc!=PNNEST_CONFLICT&&rc!=PNNEST_LIMIT&&
       !(pnnest_native_cm24.admission_refused&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY)))storage_stop(rc);
    pnnest_native_cm24.active=0;active_lease=0;
    int release=pnns_cm24_release(&lease);if(release)storage_stop(release);
    release=pnlog_cm24_resume(&logger);if(release)storage_stop(release);
    pnnest_native_cm24.result=rc;
    if(rc)pnnest_native_cm24.notice_pending=1;
}
static int paused_transfer(uint32_t direction) {
    struct pnlog_cm24_receipt logger={0};struct pnns_cm24_lease lease={0};
    int rc=pnlog_cm24_pause(&logger);if(rc)storage_stop(rc);
    rc=pnns_cm24_acquire(&lease);if(rc)storage_stop(rc);
    rc=run(&lease,direction);
    if(!soft_result(rc))storage_stop(rc); /* uncertain storage is never resumed as writable */
    int release=pnns_cm24_release(&lease);if(release)storage_stop(release);
    release=pnlog_cm24_resume(&logger);if(release)storage_stop(release);
    return rc;
}
NATIVE_ARM int pnnest_cm24_startup_transfer(void){return paused_transfer(PNNEST_INBOUND);}
__attribute__((noinline)) static int review_pending(void *parent){
    if(status_visible)return PNNEST_BUSY;
    if(pnnest_native_cm24.recovery_pending&&!pnnest_native_cm24.active&&!active_lease&&
       !FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)()){
        const char*language=FN(const char*(*)(void),PNGUI_LANGUAGE)();
        int zh=language&&language[0]=='z'&&language[1]=='h';
        static const char id[]="DLG PHOE - Resume Nest files";
        const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
        uint16_t english[192];
        status_visible=1;
        int choice=FN(int32_t(*)(void*,const uint16_t*,const uint16_t*,const uint32_t*),PNGUI_CONFIRM)
            (parent,zh?u"继续传输":u"Resume transfer",
             zh?u"传输曾被中断。是否核对文件并继续移交？取消将保留当前文件。":
                pnnest_cm24_english(english,"The transfer was interrupted. Check the files and resume moving them? Cancel keeps the current files."),config);
        status_visible=0;
        if(choice!=0x13ef)return PNNEST_CANCELLED;
        recovery_request=pnnest_native_cm24.direction;
        int rc=paused_transfer(recovery_request);recovery_request=0;
        return rc;
    }
    return pnnest_native_cm24.recovery_pending?PNNEST_BUSY:pnnest_native_cm24.result;
}
__attribute__((noinline)) static int return_transfer(void *parent) {
    pnnest_native_cm24.return_ready=0;
    /* The caller has completed the original unsaved-document pipeline. */
    if(FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)())return PNNEST_BUSY;
    int rc=paused_transfer(PNNEST_OUTBOUND);
    /* A cold boot only discovers inbound recovery. Review newly discovered
     * outbound records after releasing the lease and resuming the logger. */
    if(rc==PNNEST_PENDING_DURABILITY&&pnnest_native_cm24.recovery_pending) {
        rc=review_pending(parent);
        if(rc==PNNEST_CANCELLED||rc==PNNEST_BUSY)
            return rc;
    }
    /* A status acknowledgement is not consent to skip the transfer. The
     * explicit original OK/Cancel choice runs after all storage is released. */
    if(rc!=PNNEST_LOW_BATTERY&&rc!=PNNEST_NO_SPACE&&rc!=PNNEST_NO_MEMORY)show_status(parent);
    rc=pnnest_cm24_return_outcome(rc,pnnest_native_cm24.admission_refused,confirm_return_without_transfer,parent,
        &pnnest_native_cm24.return_ready);
    if(!rc&&FN(uint32_t (*)(void),PNGUI_CURRENT_DOCUMENT)()) {
        pnnest_native_cm24.return_ready=0;return PNNEST_CANCELLED;
    }
    return rc;
}
/* Fixed entry lets the existing small lifecycle modules import one exact
 * reviewed ABI while this module owns its separately bounded code/data. */
__attribute__((noinline)) static int native_entry(void *context,uint32_t direction) {
    if(direction==PNNEST_INBOUND)return pnnest_cm24_after_mount(context);
    if(direction==PNNEST_OUTBOUND)return pnnest_cm24_before_return(context);
    if(direction==3)return return_transfer(context);
    if(direction==4){
        retry_queue_setup();(void)review_pending(context);
        /* Acknowledged notices stay consumed; a new transfer/setup owns them. */
        show_status(context);return 0;
    }
    return PNNEST_INVALID;
}

__attribute__((used,section(".text.pnnest_native_entry")))
NATIVE_ARM int pnnest_native_entry(void*context,uint32_t direction){return native_entry(context,direction);}

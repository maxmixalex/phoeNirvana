/* SPDX-License-Identifier: MIT
 * Optional exact CM24 callers. These are ordinary file services, not a VM or
 * replacement filesystem. Root/build integration must map/link this module,
 * both resident Nest ops and the matched versioned launcher context together.
 * No real-device qualification or strong lower barrier is asserted here. */
#include "pn_nest_native_cm24.h"
#include "pn_nest_cm24.h"
#include "pn_nest_handoff.h"
#include "pn_nest_retained.h"
#include "pn_nest_tree.h"
#include "pn_nest_rel31.h"
#include "pn_nest_stock31_protocol.h"
#include "pn_nest_capacity.h"
#include "../lifecycle/cm24_fs_sync.h"
#include "../lifecycle/cm24_log_pause.h"
#include "../si3_runtime/gateway.h"
#define FN(type,address) ((type)(uintptr_t)(address))
#define BUDGET 128u
extern int pnsg_nest_exchange(uint32_t,void *,uint32_t);
extern volatile uint32_t pnsi_sectors;
struct pnnest_native_report pnnest_native_cm24;
const uint32_t pnnest_retained_layout[3]={PNNEST_RETAINED_ADDRESS,PNNEST_RETAINED_BYTES,PNNEST_RETAINED_EPOCH};
static struct pnnest_cm24_copy inbound;
static struct pnnest_rel31_request input;
static struct pnns_request output;
static struct pnfs_cm24_receipt sync_receipt;
static struct pnns_cm24_lease *active_lease;
static uint32_t guest_cursor[0x134/4];
static char guest_root[256],guest_pattern[256],guest_path[256],leaf[256];
static uint32_t source_bytes;
static struct pnnest_tree tree;
static char tree_top[256],tree_stage[256],tree_target[256],source_name[256];
static uint32_t tree_direction,tree_serial;
static int tree_transfer(uint32_t,const char *);
static int guest_mkdir(const char *);
static int setup_kind(void *,const char *,uint32_t *);
static int capacity_gate(uint32_t,uint32_t,uint32_t,uint32_t);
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
       l->task!=word(0x1149a060u)||l->task!=word(0x1149a068u)||
       l->task!=FN(uint32_t (*)(void),0x10429b58u)()||
       !l->mount||!l->drive||!l->table)return PNNEST_BUSY;
    return 0;
}
static int poll(void *unused) {
    (void)unused;int rc=held(0);if(rc)return rc;
    /* Preemption is disabled by the actual lease. Reuse the same original
     * watchdog feed as boot recovery; no clock/scheduler/power fiction. */
    FN(void (*)(void),0x10338ee4u)();
#ifdef PN_NEST_POWER_ADAPTER
    extern int pnnest_cm24_power_poll(void);
    return pnnest_cm24_power_poll();
#else
    /* No qualified battery reader is a known limitation, not a normal sample. */
    return PNNEST_LOW_BATTERY;
#endif
}
static int sync_guest(void *unused){(void)unused;return pnfs_cm24_sync(&sync_receipt);}
static int host_read(void *unused,const char *name,uint32_t offset,void *data,uint32_t n,uint32_t *got) {
    (void)unused;if(pnnest_native_cm24.source_sequence==UINT32_MAX)return PNNEST_LIMIT;
    input.operation=PNNEST_REL31_READ;input.sequence=++pnnest_native_cm24.source_sequence;
    input.cursor=0;input.offset=offset;input.bytes=n;input.expected_size=source_bytes;
    const char *path=source_name[0]?source_name:name;
    copy(input.path,path,length(path)+1);
    int rc=held(0);if(rc)return rc;
    rc=pnsg_nest_exchange(7,&input,sizeof(input));if(rc)return rc;
    rc=held(0);if(rc)return rc;
    if(input.status)return input.status;
    if(input.returned>n)return PNNEST_CORRUPT;
    copy(data,input.data,input.returned);*got=input.returned;return 0;
}
static int inbound_run(void) {
    struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent};uint32_t cursor=0;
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
            if(rc!=PNNEST_PENDING_DURABILITY)return rc;
            ++pnnest_native_cm24.copied;++pnnest_native_cm24.pending;continue;
        }
        if(input.kind!=PNNEST_REGULAR||!admitted_leaf(input.path)) {
            ++pnnest_native_cm24.skipped;continue;
        }
        if(length(handoff()->launcher_queue)+length(input.path)>=256){++pnnest_native_cm24.skipped;continue;}
        copy(leaf,input.path,length(input.path)+1);source_bytes=input.size;source_name[0]=0;
        rc=capacity_gate(PNNEST_INBOUND,source_bytes,1,0);if(rc)return rc;
        rc=pnnest_cm24_copy_inbound(&inbound,&cm24_native_file_api,&source,documents,
            leaf,source_bytes,sync_guest,0);
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc!=PNNEST_PENDING_DURABILITY)return rc;
        ++pnnest_native_cm24.copied;++pnnest_native_cm24.pending;
    }
    return PNNEST_LIMIT;
}
void pnnest_cm24_directory_event(uint32_t kind,int32_t status) {
    if(!pnnest_native_cm24.active||pnnest_native_cm24.direction!=PNNEST_OUTBOUND)return;
    if(held(0))return;
    ++pnnest_native_cm24.lower_calls;
    pnnest_native_cm24.lower_status=kind==pnnest_native_cm24.lower_expected?status:PNNEST_CORRUPT;
}
static int cursor_valid(void) {
    return guest_cursor[0x124/4]==active_lease->mount&&
        guest_cursor[0x12c/4]==word(active_lease->mount+0x1c)&&
        guest_cursor[0x128/4]>=0x10000000u&&guest_cursor[0x128/4]<=0x11fffc98u&&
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
    int32_t native=FN(int32_t (*)(void *,const char *),0x1049691cu)(guest_cursor,guest_pattern);
    int opened=native==0;rc=held(0);if(rc)return rc;
    rc=scan_status(native,before);
    for(uint32_t i=0;!rc&&i<index;i++) {
        if((rc=held(0)))break;
        FN(void (*)(void),0x10338ee4u)();
        before=pnnest_native_cm24.lower_calls;pnnest_native_cm24.lower_expected=2;
        native=FN(int32_t (*)(void *),0x104968bcu)(guest_cursor);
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
        native=FN(int32_t (*)(void *),0x10496850u)(guest_cursor);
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
    if(output.source_delete_allowed)return PNNEST_CORRUPT;
    return output.status;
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
    if(FN(int32_t (*)(void),0x104952e4u)()!=0)return PNNEST_UNSUPPORTED;
    uint32_t n=length(path);if(!n||n>CM24_CANONICAL_PATH_MAX_BYTES||path[0]!='/')return PNNEST_LIMIT;
    guest_pattern[0]='A';guest_pattern[1]=':';
    for(uint32_t i=0;i<n;i++)guest_pattern[i+2]=path[i]=='/'?'\\':path[i];
    guest_pattern[n+2]=0;return 0;
}
static int capacity_identity(uint32_t sectors) {
    if(held(0)||!sectors||sectors>59008u||pnsi_sectors!=sectors||pnsg_config.sectors!=sectors||
       pnsg_config.magic!=0x33475350u||word(active_lease->mount)!=0x114cc29cu||
       active_lease->handle>65535u||
       *(volatile uint16_t *)(uintptr_t)(active_lease->mount+0x16)!=active_lease->handle||
       *(volatile uint16_t *)(uintptr_t)(active_lease->drive+0x21c)!=active_lease->handle||
       word(0x114cc29cu+23u*4u)!=0x104caed4u||FN(int32_t (*)(void),0x104952e4u)()!=0)return PNNEST_IO;
    return 0;
}
static int capacity_gate(uint32_t direction,uint32_t bytes,uint32_t files,uint32_t directories) {
    pnnest_native_cm24.admission_refused=0;
    uint32_t sectors=pnsi_sectors;int rc=capacity_identity(sectors);if(rc)return rc;
    rc=guest_native_path(pnnest_cm24_documents());if(rc)return rc;
    rc=pnnest_capacity_check((pnnest_capacity_api *)(uintptr_t)0x104caed4u,(uint16_t)active_lease->handle,guest_pattern,sectors*2048u,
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
    if(!in_tree){rc=capacity_gate(PNNEST_OUTBOUND,bytes,1,0);if(rc)return rc;
        rc=sync_guest(0);if(rc)return rc;rc=held(0);if(rc)return rc;}
    int32_t native=api->stat(guest_path,&before);rc=held(0);if(rc)return rc;
    if(native)return PNNEST_IO;
    if((before.mode&0xf000)!=0x8000u||before.bytes!=bytes)return PNNEST_CONFLICT;
    int32_t fd=api->open(guest_path,0x01u,0);rc=held(0);if(rc)return rc;
    if(fd<0)return PNNEST_IO;
    zero(&output,sizeof(output));copy(output.name,target_name,length(target_name)+1);output.total=bytes;
    rc=destination(PNNS_BEGIN);uint32_t opened=!rc,done=0;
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
    if(!rc&&output.state!=PNNS_SEALED)rc=PNNEST_CORRUPT;
    if(!rc)rc=destination(PNNS_PUBLISH);
    while(!rc&&output.state==PNNS_PUBLISHED_VERIFY){rc=poll(0);if(rc)break;rc=destination(PNNS_VERIFY);}
    if(output.source_delete_allowed)return PNNEST_CORRUPT;
    if(rc==PNNEST_CANCELLED||rc==PNNEST_LOW_BATTERY) {
        int cancel=cancel_destination(PNNS_CANCEL);if(cancel)return cancel;
    }
    return rc;
}
static int outbound_run(void) {
    const char *docs=pnnest_cm24_documents();uint32_t d=length(docs);
    if(!d||d==256||docs[0]!='/')return PNNEST_UNSUPPORTED;
    while(d>1&&docs[d-1]=='/')--d;
    if(d+20>=256)return PNNEST_LIMIT;
    copy(guest_root,docs,d);copy(guest_root+d,"/phoeNirvana/nest",18);
    uint32_t n=length(guest_root);
    uint32_t queue_kind;int rc=setup_kind(0,guest_root,&queue_kind);if(rc)return rc;
    if(queue_kind!=PNNEST_DIRECTORY)return PNNEST_CONFLICT;
    /* The original current-drive getter and acquired lease pin mounted drive0.
     * This is the same native path conversion proven by boot recovery. */
    if(FN(int32_t (*)(void),0x104952e4u)()!=0)return PNNEST_UNSUPPORTED;
    if(n+7>=256)return PNNEST_LIMIT;
    guest_pattern[0]='A';guest_pattern[1]=':';
    for(uint32_t i=0;i<n;i++)guest_pattern[i+2]=guest_root[i]=='/'?'\\':guest_root[i];
    copy(guest_pattern+n+2,"\\*.*",5);
    for(uint32_t i=0;i<BUDGET;i++) {
        if(pnnest_native_cm24.visited>=BUDGET)return PNNEST_LIMIT;
        uint32_t bytes=0,kind=0;int rc=guest_next(i,&bytes,&kind);
        if(rc==PNNEST_ABSENT)return pnnest_native_cm24.pending?PNNEST_PENDING_DURABILITY:0;
        if(rc)return rc;
        if(dot_entry(leaf))continue;
        ++pnnest_native_cm24.visited;
        /* Both original filesystems have component evidence for strict UTF-8
         * and interior spaces. Tree transactions require separate ownership. */
        if(kind==PNNEST_DIRECTORY&&admitted_leaf(leaf)) {
            rc=tree_transfer(PNNEST_OUTBOUND,leaf);
            /* Restore even on a benign conflict/unsupported subtree. */
            guest_pattern[0]='A';guest_pattern[1]=':';
            for(uint32_t k=0;k<n;k++)guest_pattern[k+2]=guest_root[k]=='/'?'\\':guest_root[k];
            copy(guest_pattern+n+2,"\\*.*",5);
            if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
            if(rc==PNNEST_UNSUPPORTED){++pnnest_native_cm24.skipped;continue;}
            if(rc!=PNNEST_PENDING_DURABILITY)return rc;
            ++pnnest_native_cm24.copied;++pnnest_native_cm24.pending;continue;
        }
        if(kind!=PNNEST_REGULAR||!admitted_leaf(leaf)||bytes>PNNEST_MAX_FILE_BYTES) {
            ++pnnest_native_cm24.skipped;continue;
        }
        uint32_t m=length(leaf);
        if(n+1+m>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_LIMIT;
        copy(guest_path,guest_root,n);guest_path[n]='/';copy(guest_path+n+1,leaf,m+1);
        rc=export_file(bytes,leaf,0);
        if(rc==PNNEST_CONFLICT){++pnnest_native_cm24.conflicts;continue;}
        if(rc!=PNNEST_PENDING_DURABILITY)return rc;
        ++pnnest_native_cm24.copied;++pnnest_native_cm24.pending;
    }
    return PNNEST_LIMIT;
}
static int joined(const char *root,const char *relative,char *out,uint32_t limit) {
    uint32_t n=length(root),m=length(relative);if(!n||n==256||m==256)return PNNEST_LIMIT;
    while(n>1&&root[n-1]=='/')--n;
    if(n+(n!=1)+m>limit)return PNNEST_LIMIT;
    copy(out,root,n);if(n!=1)out[n++]='/';copy(out+n,relative,m+1);return 0;
}
static int tree_poll(void *unused){(void)unused;int rc=held(0);if(!rc)FN(void (*)(void),0x10338ee4u)();return rc;}
static int tree_next(void *unused,const char *directory,uint32_t index,char *name,uint32_t *kind,uint32_t *bytes) {
    (void)unused;int rc=held(0);if(rc)return rc;
    if(tree_direction==PNNEST_INBOUND) {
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
    rc=joined(guest_root,directory,guest_path,CM24_CANONICAL_PATH_MAX_BYTES-5);if(rc)return rc;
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
        uint32_t host=length(handoff()->host_documents),relative=n-root-1;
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
    int32_t native=FN(int32_t (*)(const char *),0x104cbfdcu)(guest_pattern);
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
    int32_t native=FN(int32_t (*)(uint8_t *,const char *),0x104cca6cu)(&attributes,guest_pattern);
    rc=held(0);if(rc)return rc;
    if(native)return native==-3024?PNNEST_ABSENT:PNNEST_IO;
    *kind=(attributes&14)?PNNEST_OTHER:(attributes&16)?PNNEST_DIRECTORY:PNNEST_REGULAR;
    return 0;
}
static int prepare_guest_queue(void) {
    const struct pnnest_cm24_source guard={0,poll,held,0,0};uint32_t created=0;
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
        rc=joined(tree_stage,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);
        return rc?rc:guest_mkdir(guest_path);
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
        rc=joined(tree_stage,tree_relative(path),guest_path,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        uint32_t n=length(guest_path),slash=n;while(slash&&guest_path[slash-1]!='/')--slash;
        if(!slash)return PNNEST_INVALID;
        copy(leaf,guest_path+slash,n-slash+1);guest_path[slash-1]=0;
        copy(source_name,path,length(path)+1);source_bytes=bytes;
        struct pnnest_cm24_source source={host_read,poll,held,0,guest_absent};
        rc=pnnest_cm24_copy_inbound(&inbound,&cm24_native_file_api,&source,
            guest_path,leaf,bytes,sync_guest,0);
    }
    return rc==PNNEST_PENDING_DURABILITY?0:rc;
}
static int tree_transfer(uint32_t direction,const char *name) {
    static const struct pnnest_tree_ops ops={tree_next,tree_poll,tree_admit,tree_directory,tree_file};
    if(!admitted_leaf(name)||tree_serial==UINT32_MAX)return PNNEST_LIMIT;
    copy(tree_top,name,length(name)+1);tree_direction=direction;source_name[0]=0;
    if(direction==PNNEST_INBOUND) {
        const char *docs=pnnest_cm24_documents();int rc=joined(docs,tree_top,tree_target,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
        char temporary[25]=".pnnest-dir-00000000.tmp";static const char hex[]="0123456789abcdef";
        ++tree_serial;for(uint32_t i=0;i<8;i++)temporary[12+i]=hex[(tree_serial>>(28-4*i))&15];
        rc=joined(docs,temporary,tree_stage,CM24_CANONICAL_PATH_MAX_BYTES);if(rc)return rc;
    }
    int rc=pnnest_tree_walk(&tree,&ops,0,tree_top,0);if(rc)return rc;
    if(pnnest_native_cm24.visited>BUDGET||tree.entries-1>BUDGET-pnnest_native_cm24.visited)return PNNEST_LIMIT;
    pnnest_native_cm24.visited+=tree.entries-1;
    uint8_t inventory[32];copy(inventory,tree.inventory,32);uint32_t entries=tree.entries;
    rc=poll(0);if(rc)return rc;
    rc=capacity_gate(direction,tree.bytes,tree.files,tree.directories);if(rc)return rc;
    if(direction==PNNEST_INBOUND) {
        rc=guest_absent(0,tree_target);if(rc)return rc;
        rc=guest_mkdir(tree_stage);if(rc)return rc;
    } else {
        rc=sync_guest(0);if(rc)return rc;rc=held(0);if(rc)return rc;
        zero(&output,sizeof(output));copy(output.name,tree_top,length(tree_top)+1);
        output.total=entries-1;output.offset=tree.bytes;output.bytes=tree.files;
        rc=destination(PNNS_TREE_BEGIN);if(rc)return admission_result(rc);
    }
    rc=pnnest_tree_walk(&tree,&ops,0,tree_top,1);
    if(!rc)for(uint32_t i=0;i<32;i++)if(inventory[i]!=tree.inventory[i]){rc=PNNEST_CONFLICT;break;}
    if(!rc&&entries!=tree.entries)rc=PNNEST_CONFLICT;
    if(!rc)rc=poll(0);
    if(direction==PNNEST_OUTBOUND) {
        zero(&output,sizeof(output));
        if(rc) {
            if(rc==PNNEST_CANCELLED||rc==PNNEST_LOW_BATTERY||rc==PNNEST_CONFLICT||rc==PNNEST_UNSUPPORTED||rc==PNNEST_LIMIT||
               (pnnest_native_cm24.admission_refused&&(rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY))) {
                int cancelled=cancel_destination(PNNS_TREE_CANCEL);
                if(cancelled)return cancelled;
            }
            return rc;
        }
        rc=destination(PNNS_TREE_PUBLISH);
        if(rc==PNNEST_CONFLICT) {
            zero(&output,sizeof(output));int cancelled=cancel_destination(PNNS_TREE_CANCEL);
            if(cancelled)return cancelled;
        }
        return rc;
    }
    if(rc)return rc;
    int32_t native=cm24_native_file_api.rename(tree_stage,tree_target);
    rc=held(0);if(rc)return rc;
    if(native){int32_t *error=cm24_native_file_api.errno_addr();return error&&*error==17?PNNEST_CONFLICT:PNNEST_IO;}
    rc=sync_guest(0);if(rc)return rc;
    rc=held(0);return rc?rc:PNNEST_PENDING_DURABILITY;
}
static int run(struct pnns_cm24_lease *lease,uint32_t direction) {
    if(pnnest_native_cm24.active)return PNNEST_BUSY;
    if(!pnnest_retained_valid((const struct pnnest_retained *)(uintptr_t)PNNEST_RETAINED_ADDRESS,
                             pnsg_config.epoch))
        return PNNEST_UNSUPPORTED;
    active_lease=lease;if(held(0)){active_lease=0;return PNNEST_BUSY;}
    pnnest_native_cm24.active=1;pnnest_native_cm24.direction=direction;
    pnnest_native_cm24.visited=pnnest_native_cm24.copied=pnnest_native_cm24.conflicts=0;
    pnnest_native_cm24.skipped=pnnest_native_cm24.pending=0;
    pnnest_native_cm24.admission_refused=0;
    int rc=prepare_guest_queue();
    if(!rc)rc=direction==PNNEST_INBOUND?inbound_run():outbound_run();
    pnnest_native_cm24.result=rc;
    if(pnnest_native_cm24.visited||(rc&&rc!=PNNEST_ABSENT))pnnest_native_cm24.notice_pending=1;
    pnnest_native_cm24.active=0;active_lease=0;return rc;
}
int pnnest_cm24_after_mount(struct pnns_cm24_lease *lease){return run(lease,PNNEST_INBOUND);}
int pnnest_cm24_startup_result(int result) {
    return !pnnest_native_cm24.active&&!active_lease&&
        pnnest_native_cm24.direction==PNNEST_INBOUND&&pnnest_native_cm24.result==result&&soft_result(result);
}
int pnnest_cm24_before_return(struct pnns_cm24_lease *lease) {
    active_lease=lease;int rc=held(0);active_lease=0;
    if(rc||!pnnest_native_cm24.return_ready)return PNNEST_BUSY;
    pnnest_native_cm24.return_ready=0;return 0;
}
static void append(uint16_t *out,uint32_t *at,const uint16_t *text) {
    while(*text&&*at<191)out[(*at)++]=*text++;
    out[*at]=0;
}
static void number(uint16_t *out,uint32_t *at,uint32_t n) {
    uint16_t reverse[10];uint32_t count=0;
    do {reverse[count++]=(uint16_t)('0'+n%10);n/=10;}while(n&&count<10);
    while(count&&*at<191)out[(*at)++]=reverse[--count];
    out[*at]=0;
}
static void show_status(void *parent) {
    if(pnnest_native_cm24.active||active_lease||!pnnest_native_cm24.notice_pending)return;
    const char *language=FN(const char *(*)(void),0x10061c3cu)();
    int zh=language&&language[0]=='z'&&language[1]=='h';uint16_t body[192];uint32_t at=0;body[0]=0;
    append(body,&at,zh?u"Nest：已复制 ":u"Nest: copied ");number(body,&at,pnnest_native_cm24.copied);
    append(body,&at,zh?u"，冲突 ":u", conflicts ");number(body,&at,pnnest_native_cm24.conflicts);
    append(body,&at,zh?u"，跳过 ":u", skipped ");number(body,&at,pnnest_native_cm24.skipped);
    if(pnnest_native_cm24.result==PNNEST_LOW_BATTERY)
        append(body,&at,zh?u"。电量偏低或状态未知，已暂停。":u". Paused: battery is low or unverified.");
    if(pnnest_native_cm24.result==PNNEST_NO_SPACE)
        append(body,&at,zh?u"。可用空间不足，尚未开始下一项复制。":u". Insufficient space to begin the next copy.");
    if(pnnest_native_cm24.result==PNNEST_NO_MEMORY)
        append(body,&at,zh?u"。内存不足，尚未开始下一项复制。":u". Insufficient memory to begin the next copy.");
    if(pnnest_native_cm24.setup_result==PNNEST_CONFLICT)
        append(body,&at,zh?u"。Nest 文件夹名称被其他类型项目占用。":u". A Nest folder name is occupied by another item type.");
    else if(pnnest_native_cm24.result<0&&pnnest_native_cm24.result!=PNNEST_CONFLICT&&pnnest_native_cm24.result!=PNNEST_LIMIT)
        append(body,&at,zh?u"。传输未完成。":u". Transfer stopped.");
    append(body,&at,zh?u" 所有源文件均保留。复制尚未证明断电持久性。":u" All source files are kept. Power-loss durability is unverified.");
    static const char id[]="DLG PHOE - Nest status";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    FN(void (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),0x10041648u)
        (parent,zh?u"Nest 传输状态":u"Nest transfer status",body,config);
    pnnest_native_cm24.notice_pending=0;
}
__attribute__((noreturn)) static void storage_stop(int result) {
    pnnest_native_cm24.result=result;
    /* An uncertain lease/storage failure cannot resume writable UI. Retain
     * receipts and the original interrupt state for the explicit stop path. */
    for(;;)FN(void (*)(void),0x10338ee4u)();
}
static int confirm_return_without_transfer(void *parent) {
    if(pnnest_native_cm24.active||active_lease)return 0;
    const char *language=FN(const char *(*)(void),0x10061c3cu)();
    int zh=language&&language[0]=='z'&&language[1]=='h';
    static const char id[]="DLG PHOE - Nest return choice";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    uint16_t body[192];uint32_t at=0;body[0]=0;
    if(pnnest_native_cm24.result==PNNEST_LOW_BATTERY)
        append(body,&at,zh?u"电量偏低或状态未知。":u"Battery is low or unverified. ");
    else if(pnnest_native_cm24.result==PNNEST_NO_SPACE)
        append(body,&at,zh?u"可用空间不足。":u"Insufficient storage space. ");
    else append(body,&at,zh?u"可用内存不足。":u"Insufficient memory. ");
    append(body,&at,zh?u"确定：保留 Nest 队列并继续返回原厂系统。取消：留在当前系统。所有源文件均保留。":
        u"OK: keep the Nest queue and return to the original system. Cancel: stay in this system. All sources are kept.");
    int rc=FN(int32_t (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),0x10041044u)
        (parent,zh?u"Nest 传输已暂停":u"Nest transfer paused",body,config);
    pnnest_native_cm24.return_choice=rc;pnnest_native_cm24.notice_pending=0;
    return rc;
}
static void retry_queue_setup(void) {
    if(!pnnest_native_cm24.setup_pending||pnnest_native_cm24.active||active_lease||
       FN(uint32_t (*)(void),0x1004b704u)())return;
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
int pnnest_cm24_startup_transfer(void){return paused_transfer(PNNEST_INBOUND);}
static int return_transfer(void *parent) {
    pnnest_native_cm24.return_ready=0;
    /* The caller has completed the original unsaved-document pipeline. */
    if(FN(uint32_t (*)(void),0x1004b704u)())return PNNEST_BUSY;
    int rc=paused_transfer(PNNEST_OUTBOUND);
    /* A status acknowledgement is not consent to skip the transfer. The
     * explicit original OK/Cancel choice runs after all storage is released. */
    if(rc!=PNNEST_LOW_BATTERY&&rc!=PNNEST_NO_SPACE&&rc!=PNNEST_NO_MEMORY)show_status(parent);
    rc=pnnest_cm24_return_outcome(rc,pnnest_native_cm24.admission_refused,confirm_return_without_transfer,parent,
        &pnnest_native_cm24.return_ready);
    if(!rc&&FN(uint32_t (*)(void),0x1004b704u)()) {
        pnnest_native_cm24.return_ready=0;return PNNEST_CANCELLED;
    }
    return rc;
}
/* Fixed entry lets the existing small lifecycle modules import one exact
 * reviewed ABI while this module owns its separately bounded code/data. */
__attribute__((used,section(".text.pnnest_native_entry")))
int pnnest_native_entry(void *context,uint32_t direction) {
    if(direction==PNNEST_INBOUND)return pnnest_cm24_after_mount(context);
    if(direction==PNNEST_OUTBOUND)return pnnest_cm24_before_return(context);
    if(direction==3)return return_transfer(context);
    if(direction==4){retry_queue_setup();show_status(context);return 0;}
    return PNNEST_INVALID;
}

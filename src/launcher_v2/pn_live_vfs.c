/* SPDX-License-Identifier: MIT
 * Only native VFS, logger and preemption calls change original OS state.
 * No globals, patched firmware, injected PC or private resident lease.
 * The full IRQ/HISR/indirect dependency closure is still unqualified.
 */
#include "pn_live_vfs.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"
#include "expected_stock_code.h"

#include "pn_live_platform.h"
#include "pn_live_layout.h"
#ifdef PN_UNIFIED
#include "pn_platform_identity.h"
#endif

#if defined(PN_UNIFIED) && defined(PNL_CX_EXACT_ABI)
uint32_t pnl_live_rel_entry(unsigned index) {
    const struct pnl_live_layout *layout = pnl_native();
    return layout && index < 27 ? pnl_operation(primary_rel, layout->v_rel_base, index) : 0;
}
#endif

static void clear(void *p,uint32_t n) { uint8_t *b=p;while(n--)*b++=0; }
static int span(uint32_t a,uint32_t n,uint32_t lo,uint32_t hi) {
    return n&&a>=lo&&a<hi&&n<=hi-a;
}
void __attribute__((noinline)) pnl_live_cpu_read(struct pnl_live_cpu *c) {
    __asm__ volatile("mrs %0,cpsr":"=r"(c->cpsr));
    __asm__ volatile("mov %0,sp":"=r"(c->sp));
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(c->control));
    __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(c->ttbr));
    __asm__ volatile("mrc p15,0,%0,c3,c0,0":"=r"(c->dacr));
}
uint32_t __attribute__((noinline)) pnl_live_interrupts(uint32_t mask) {
    uint32_t old,now;
    __asm__ volatile("mrs %0,cpsr\n"
                     "bic %1,%0,#0xc0\n"
                     "orr %1,%1,%2\n"
                     "msr cpsr_c,%1"
                     :"=&r"(old),"=&r"(now):"r"(mask&0xc0u):"memory","cc");
    return old&0xc0u;
}
uint32_t __attribute__((noinline)) pnl_live_preemption(uint32_t v) {
    return ((uint32_t(*)(uint32_t))pnl_native()->v_native_preemption)(v);
}
int32_t __attribute__((noinline)) pnl_live_unmount(void) {
    return ((int32_t(*)(const char *))pnl_native()->v_native_unmount)("A");
}
int32_t __attribute__((noinline)) pnl_live_mount(void) {
    return ((int32_t(*)(const char *,const char *,const char *,uint32_t))pnl_native()->v_native_mount)
           ("REL","A","fx000",0);
}
static int cpu_profile(const struct pnl_live_cpu *c) {
    return pnl_native() && (c->cpsr&0x3fu)==0x13u&&c->control==0x5107fu&&
        c->ttbr==pnl_native()->v_ttbr&&c->dacr==3u;
}
static int table_word(uint32_t address,uint32_t *word) {
    if((address&3u)||!span(address,4,RAM_BASE,IDENTITY_END))return 0;
    *word=*(const volatile uint32_t *)(uintptr_t)address;return 1;
}
/* The exact original pnl_native()->v_ttbr and its selected low identity sections are checked
 * before these identity-addressed page-table reads. The final 2 MiB and
 * task stacks may use original coarse small/large pages, not identity VAs.
 * Domain0 is the observed manager domain. Other domains/fine/tiny mappings
 * are deliberately refused instead of guessing their access semantics. */
static int translate(const struct pnl_live_cpu *c,uint32_t va,uint32_t *pa) {
    uint32_t l1,l2,kind;
    if(!cpu_profile(c)||!table_word(pnl_native()->v_ttbr+4u*(va>>20),&l1)||((l1>>5)&15u))return 0;
    kind=l1&3u;
    if(kind==2u)*pa=(l1&0xfff00000u)|(va&0xfffffu);
    else if(kind==1u) {
        if(!table_word((l1&0xfffffc00u)+4u*((va>>12)&255u),&l2))return 0;
        if((l2&3u)==1u)*pa=(l2&0xffff0000u)|(va&0xffffu);
        else if((l2&3u)==2u)*pa=(l2&0xfffff000u)|(va&0xfffu);
        else return 0;
    } else return 0;
    return span(*pa,1,RAM_BASE,RAM_END);
}
int __attribute__((noinline)) pnl_live_memory_read(const struct pnl_live_cpu *c,
        uint32_t address,void *output,uint32_t bytes) {
    uint8_t *out=output;uint32_t left=bytes;
    if(!output||!bytes||bytes>4096u||address>UINT32_MAX-bytes)return 0;
    while(left) {
        uint32_t pa,n=4096u-(address&4095u);
        if(n>left)n=left;
        if(!translate(c,address,&pa)||!span(pa,n,RAM_BASE,RAM_END))return 0;
        const volatile uint8_t *in=(const volatile uint8_t *)(uintptr_t)address;
        for(uint32_t i=0;i<n;i++)*out++=in[i];
        address+=n;left-=n;
    }
    return 1;
}
static int fail(struct pnl_live_context *c,int32_t error,uint32_t detail) {
    c->error=error;c->detail=detail;return error;
}
static uint32_t word(struct pnl_live_context *c,uint32_t address) {
    uint32_t x=0;
    if((address&3u)||!pnl_live_memory_read(&c->entry,address,&x,4))
        fail(c,PNL_LIVE_MAPPING,address);
    return x;
}
static uint32_t half(struct pnl_live_context *c,uint32_t address) {
    uint16_t x=0;
    if((address&1u)||!pnl_live_memory_read(&c->entry,address,&x,2))
        fail(c,PNL_LIVE_MAPPING,address);
    return x;
}
static uint32_t byte(struct pnl_live_context *c,uint32_t address) {
    uint8_t x=0;
    if(!pnl_live_memory_read(&c->entry,address,&x,1))fail(c,PNL_LIVE_MAPPING,address);
    return x;
}
static int semaphore(struct pnl_live_context *c,uint32_t s) {
    if(!span(s,40,RAM_BASE,RAM_END)||(s&3u)||word(c,s+12)!=0x53454d41u||
        word(c,s+24)!=1u||word(c,s+32)||word(c,s+36)||c->error)
        return fail(c,PNL_LIVE_LOCK,s);
    return 0;
}
static int custom_mutex(struct pnl_live_context *c,uint32_t m) {
    if(!span(m,56,RAM_BASE,RAM_END)||(m&3u)||word(c,m+12)||c->error)
        return fail(c,PNL_LIVE_LOCK,m);
    return semaphore(c,m+16);
}
static int code_identity(struct pnl_live_context *c) {
#if defined(PN_UNIFIED) && defined(PNL_CX_EXACT_ABI)
    const uint32_t os = *(const volatile uint32_t *)0x10000020u;
    if (os != primary_cx.os) {
        const struct pnl_cx_release *release = pnl_find_release(os);
        if (!release) return fail(c, PNL_LIVE_CODE, os);
        const struct pnl_live_layout *v = &release->live;
        const uint32_t entries[] = {v->v_native_preemption, v->v_native_unmount,
            v->v_native_mount, v->v_log_close, v->v_log_request, v->v_log_worker};
        /* Early firmware has no background logging task. */
        for (unsigned i = 0; i < (v->v_log_close ? 6u : 3u); ++i)
            if (!span(entries[i], 32, RAM_BASE, IDENTITY_END) ||
                pn_platform_identity_crc32((const void *)entries[i], 32) != release->code_crc[i])
                return fail(c, PNL_LIVE_CODE, entries[i]);
        return 0;
    }
#elif defined(PN_UNIFIED)
    if (pnl_native() == &peer_layout) {
        /* These windows are within the immutable identity map checked above.
         * Retain the same spans without shipping a second copy of stock code. */
        for (unsigned i = 0; i < sizeof(peer_code) / sizeof(*peer_code); ++i) {
            const struct pnl_live_window *w = peer_code + i;
            if (!span(w->address, w->size, RAM_BASE, IDENTITY_END) ||
                pn_platform_identity_crc32((const void *)w->address, w->size) != w->crc)
                return fail(c, PNL_LIVE_CODE, w->address);
        }
        return 0;
    }
#endif
    uint8_t actual[32];
    for(uint32_t i=0;i<PNL_STOCK_RANGE_COUNT;i++) {
        const struct pnl_stock_range *r=&pnl_stock_ranges[i];
        for(uint32_t off=0;off<r->bytes;off+=sizeof(actual)) {
            uint32_t n=r->bytes-off;if(n>sizeof(actual))n=sizeof(actual);
            if(!pnl_live_memory_read(&c->entry,r->address+off,actual,n))
                return fail(c,PNL_LIVE_MAPPING,r->address+off);
            for(uint32_t j=0;j<n;j++)
                if(actual[j]!=pnl_stock_bytes[r->offset+off+j])
                    return fail(c,PNL_LIVE_CODE,r->address+off+j);
        }
    }
    return 0;
}
static int task(struct pnl_live_context *c) {
    struct pnl_live_cpu now;uint32_t t,lo,hi,pa;
    pnl_live_cpu_read(&now);
    if(!cpu_profile(&now)||(now.cpsr&0xc0u)!=0xc0u)return fail(c,PNL_LIVE_CPU,now.cpsr);
    t=word(c,pnl_native()->v_current);
    if(!span(t,0x5c,RAM_BASE,RAM_END)||t!=word(c,pnl_native()->v_execute)||
        word(c,t+12)!=0x5441534bu||byte(c,t+0x18)||byte(c,t+0x5a)||
        byte(c,t+0x1b)>1u||word(c,t+0x38)||word(c,pnl_native()->v_protect)||word(c,pnl_native()->v_protect+4)||c->error)
        return fail(c,PNL_LIVE_TASK,t);
    if(c->task&&c->task!=t)return fail(c,PNL_LIVE_TASK,t);
    lo=word(c,t+0x24);hi=word(c,t+0x28);
#ifdef PNL_CX_EXACT_ABI
    /* Ndless can leave a physical heap pointer in stack_start while
     * stack_end and the native size still describe the GUI task's VA.
     * Reconstruct that original interval first. Some releases filled
     * the extension table at 4 KiB strides with 64 KiB descriptors.
     * Never depend on that alias when the native stack suffices. */
    const uint32_t extra=128u*1024u;
    uint32_t physical=0;
    if(lo<hi&&hi-lo>extra) {
        uint32_t bytes=word(c,t+0x30);
        if(c->error||bytes<8192u||bytes>extra||hi>UINT32_MAX-8u||
           hi+8u<bytes+extra||(lo&4095u)||!span(lo,extra,RAM_BASE,IDENTITY_END))
            return fail(c,PNL_LIVE_STACK,now.sp);
        uint32_t native=hi+8u-bytes;
        if(native&4095u)return fail(c,PNL_LIVE_STACK,native);
        if(now.sp>=native && now.sp-native>=8192u) {
            lo=native;
        } else {
            /* The live stack or its required headroom touches the
             * extension. Validate the entire allocation page by page. */
            physical=lo;
            lo=native-extra;
        }
    }
    if(lo>=hi||hi-lo<8192u||(now.sp&3u)||
#else
    if(lo>=hi||hi-lo>128u*1024u||hi-lo<8192u||(now.sp&3u)||
#endif
        now.sp<lo||now.sp>hi||now.sp-lo<8192u||
        !translate(&now,lo,&pa)||!translate(&now,hi,&pa)||
        !translate(&now,now.sp,&pa)||c->error)
        return fail(c,PNL_LIVE_STACK,now.sp);
    /* Count pages before iterating. Incrementing a highest-VA page would
     * wrap to zero and inspect unrelated addresses after the real stack. */
    uint32_t first=lo&~4095u,last=hi&~4095u;
    uint32_t pages=((last-first)>>12)+1u; /* <=33 plus 32 extension pages */
    for(uint32_t i=0;i<pages;i++) {
        uint32_t a=first+i*4096u; /* <=last, so this addition cannot wrap */
        if(!translate(&now,a,&pa))return fail(c,PNL_LIVE_STACK,a);
#ifdef PNL_CX_EXACT_ABI
        if(physical&&a-lo<extra&&pa!=physical+(a-lo))
            return fail(c,PNL_LIVE_STACK,a);
#endif
    }
    c->task=t;c->stack_low=lo;c->stack_high=hi;
    return 0;
}
int32_t pnl_live_validate(struct pnl_live_context *c,uint32_t attached,
                         uint32_t same_owner,uint32_t check_code) {
    const struct pnl_live_layout *layout = pnl_native();
    if (!layout) return PNL_LIVE_CODE;
    uint32_t table,entries,count,tm,lm,sm,drive,volume,dt,held=0;
    if(!c||attached>1u||same_owner>2u||check_code>1u)return PNL_LIVE_ARGUMENT;
    c->error=0;c->detail=0;
    if(!cpu_profile(&c->entry))return fail(c,PNL_LIVE_CPU,c->entry.control);
    for(uint32_t i=0x100u;i<(IDENTITY_END>>20);i++) {
        uint32_t x;
        if(!table_word(pnl_native()->v_ttbr+4u*i,&x)||x!=((i<<20)|0xc1eu))
            return fail(c,PNL_LIVE_MAPPING,pnl_native()->v_ttbr+4u*i);
    }
    if(check_code&&code_identity(c))return c->error;
    if(task(c))return c->error;
    if(same_owner&&byte(c,c->task+0x1b))return fail(c,PNL_LIVE_PREEMPTION,c->task);
    for(uint32_t i=0;i<8;i++)if(semaphore(c,pnl_native()->v_locks+40u*i))return c->error;
    for(uint32_t i=0;i<10;i++) {
        if(word(c,pnl_native()->v_files+16u*i+8)&1u) {
#ifdef PNL_LOG_CLOSE
            /* The initial CX observation must check the native callbacks,
             * volume and locks before the logger can make a VFS call. */
            if(pnl_native()->v_log_close && attached && !same_owner && check_code && c->stage==1) {
                held=pnl_native()->v_files+16u*i;
            } else
#endif
            return fail(c,PNL_LIVE_HANDLES,pnl_native()->v_files+16u*i);
        }
        if(i&&(word(c,pnl_native()->v_mounts+40u*i+12)&1u))return fail(c,PNL_LIVE_MOUNT,pnl_native()->v_mounts+40u*i);
        if(i&&(word(c,pnl_native()->v_drivers+0x88u*i+8)&1u))return fail(c,PNL_LIVE_MOUNT,pnl_native()->v_drivers+0x88u*i);
    }
    /* Registration stores an eight-byte name area; bytes after REL's NUL
     * are not padding (the actual table contains adjacent "fx0" bytes). */
    if(word(c,pnl_native()->v_drivers)!=0x004c4552u||word(c,pnl_native()->v_drivers+8)!=1u||
        word(c,pnl_native()->v_mounts)!=pnl_native()->v_drivers+0x14u||word(c,pnl_native()->v_mounts+4)!=pnl_native()->v_drivers||
        word(c,pnl_native()->v_mounts+8)!=pnl_native()->v_device||half(c,pnl_native()->v_mounts+20)||half(c,pnl_native()->v_mounts+22)!=1u||
        word(c,pnl_native()->v_mounts+32)!=0x78660041u||word(c,pnl_native()->v_mounts+36)!=0x00303030u||c->error)
        return fail(c,PNL_LIVE_MOUNT,pnl_native()->v_mounts);
    for(uint32_t i=0;i<27;i++)if(word(c,pnl_native()->v_drivers+0x14u+4u*i)!=
        pnl_operation(primary_rel, layout->v_rel_base, i))
        return fail(c,PNL_LIVE_CODE,pnl_native()->v_drivers+0x14u+4u*i);
    for(uint32_t i=0;i<5;i++)if(word(c,pnl_native()->v_device+4u*i)!=
        pnl_operation(primary_fx, layout->v_fx_base, i))
        return fail(c,PNL_LIVE_CODE,pnl_native()->v_device+4u*i);
    if(word(c,pnl_native()->v_drivers+12)!=attached||word(c,pnl_native()->v_device+28)!=attached||
        word(c,pnl_native()->v_mounts+12)!=attached||word(c,pnl_native()->v_mounts+16)!=attached||
        ((word(c,pnl_native()->v_mounts+28)!=0u)!=attached)||half(c,pnl_native()->v_device+20)!=1u||c->error)
        return fail(c,PNL_LIVE_REFERENCES,pnl_native()->v_mounts);
    table=word(c,pnl_native()->v_table_slot);tm=word(c,table);entries=word(c,table+4);count=half(c,table+8);
    lm=word(c,pnl_native()->v_list_mutex);sm=word(c,pnl_native()->v_serial_mutex);
    if(!span(table,12,RAM_BASE,RAM_END)||!count||count>256u||
        !span(entries,count*0x368u,RAM_BASE,RAM_END)||c->error)
        return fail(c,PNL_LIVE_HANDLES,table);
    if(same_owner&&(table!=c->table||tm!=c->table_mutex||lm!=c->list_mutex||sm!=c->serial_mutex))
        return fail(c,PNL_LIVE_HANDLES,table);
    if(custom_mutex(c,tm)||custom_mutex(c,lm)||custom_mutex(c,sm))return c->error;
    for(uint32_t i=0;!held && i<count;i++)if(word(c,entries+i*0x368u+0x35cu))
        return fail(c,PNL_LIVE_HANDLES,entries+i*0x368u);
    if(word(c,pnl_native()->v_special_drive))return fail(c,PNL_LIVE_LOCK,pnl_native()->v_special_drive);
    drive=word(c,pnl_native()->v_drive_head);
    if(!attached) {
        /* Native detach frees the old drive and its mutex. Never dereference
         * the saved freed address. A single-volume baseline now has no head. */
        if(drive||c->error)return fail(c,PNL_LIVE_DETACH,drive);
        return 0;
    }
    if(!span(drive,0x228,RAM_BASE,RAM_END)||word(c,drive+4)||
        word(c,drive+16)!=0x55aaaa55u||half(c,drive+0x21c)!=1u||
        word(c,drive+0x220)!=1u||c->error)return fail(c,PNL_LIVE_REFERENCES,drive);
    volume=word(c,drive+8);dt=word(c,drive);
    if(!span(volume,4,RAM_BASE,RAM_END)||custom_mutex(c,dt))return fail(c,PNL_LIVE_LOCK,dt);
    if(same_owner==1u&&(drive!=c->drive||volume!=c->volume))return fail(c,PNL_LIVE_REFERENCES,drive);
    c->drive=drive;c->volume=volume;c->table=table;c->table_mutex=tm;c->list_mutex=lm;c->serial_mutex=sm;
    if(held && !c->error)return fail(c,PNL_LIVE_HANDLES,held);
    return c->error;
}
__attribute__((noreturn,noinline)) void pnl_live_uncertain(struct pnl_live_context *c,
        int32_t error,uint32_t detail) {
    if(c){c->error=error;c->detail=detail;c->stage=9;}
    /* This is an exceptional reset, never a normal return or persistence
     * success. Preserve the actual model NAND delta when observing it. */
    pn_stage_failure(0x1700u,(uint32_t)error,detail);
#ifdef PNL_CX_EXACT_ABI
    /* CX reset behavior is not qualified. Preserve the uncertain context and
     * stop here without returning to a possibly detached stock filesystem or
     * issuing an unqualified reset request. The ordinary model time bound
     * retains this failed endpoint; its observer must reject stage 9. */
    for (;;) __asm__ volatile("nop" ::: "memory");
#else
    pn_watchdog_reset_original();
#endif
}
#ifdef PNL_LOG_CLOSE
#include "pn_live_logger.inc"
#endif
static void restore_scheduling(struct pnl_live_context *c) {
#ifdef PNL_LOG_CLOSE
    logger_resume(c);
#endif
    if(pnl_live_preemption(c->old_preemption)!=8u)
        pnl_live_uncertain(c,PNL_LIVE_PREEMPTION,c->old_preemption);
    pnl_live_interrupts(c->entry.cpsr);
}
int32_t pnl_live_begin(struct pnl_live_context *c) {
    int32_t status;uint32_t old;
    if(!c)return PNL_LIVE_ARGUMENT;
    clear(c,sizeof(*c));pnl_live_cpu_read(&c->entry);
    if(!cpu_profile(&c->entry))return fail(c,PNL_LIVE_CPU,c->entry.cpsr);
    pnl_live_interrupts(0xc0u);c->stage=1;
    status=pnl_live_validate(c,1,0,1);
#ifdef PNL_LOG_CLOSE
    if(pnl_native()->v_log_close && status==PNL_LIVE_HANDLES && c->drive && span(c->detail,16,pnl_native()->v_files,pnl_native()->v_files+160u)) {
        c->error=0;
        c->log_worker=logger_owner(c);
        if(c->log_worker)status=0;
        else c->error=status;
    }
#endif
    if(status){pnl_live_interrupts(c->entry.cpsr);return status;}
    c->old_preemption=byte(c,c->task+0x1b)?10u:8u;
    old=pnl_live_preemption(8u);c->stage=2;
    if(old!=c->old_preemption)pnl_live_uncertain(c,PNL_LIVE_PREEMPTION,old);
#ifdef PNL_LOG_CLOSE
    if(c->log_worker) {
        if(logger_owner(c)!=c->log_worker) {
            restore_scheduling(c);
            return fail(c,PNL_LIVE_HANDLES,c->log_worker);
        }
        /* Native helper flushes, closes and marks the stock stream
         * closed. Never change a descriptor, task or flag by hand. */
        pnl_live_interrupts(0);
        ((void(*)(void))pnl_native()->v_log_close)();
        pnl_live_interrupts(0xc0u);
        c->log_paused=word(c,pnl_native()->v_log_closed)==1u;
        if(!c->log_paused) {
            restore_scheduling(c);
            return fail(c,PNL_LIVE_LOGGER,c->log_worker);
        }
    }
#endif
    /* The same native volume must now have zero open VFS and REL handles. */
    status=pnl_live_validate(c,1,1,0);
    if(status){restore_scheduling(c);return status;}
    /* The normal API needs the real IRQ-driven OS clock and native waits.
     * Disabling task preemption is not IRQ/HISR ownership. Normal VFS/REL
     * locks and the actual unmount's open-handle check still execute. */
    c->stage=3;c->unmount_called=1;
    pn_stage_note(PN_STAGE_DISPLAY_CAPTURE,0x4c560003u,c->task);
    pnl_live_interrupts(0);status=pnl_live_unmount();pnl_live_interrupts(0xc0u);
    c->unmount_status=(uint32_t)status;
    if(status) {
        if(pnl_live_validate(c,1,1,0))pnl_live_uncertain(c,PNL_LIVE_UNMOUNT,c->detail);
        restore_scheduling(c);return fail(c,PNL_LIVE_UNMOUNT,(uint32_t)status);
    }
    if(pnl_live_validate(c,0,1,0))pnl_live_uncertain(c,PNL_LIVE_DETACH,c->detail);
    c->detached_verified=1;c->stage=4;
    pn_stage_note(PN_STAGE_DISPLAY_CAPTURE,0x4c560004u,0);
    return 0; /* I/F masked; real original VFS has detached the only volume. */
}
void pnl_live_restore(struct pnl_live_context *c) {
    int32_t status;
    if(!c||!c->detached_verified||c->remount_called||c->stage!=4)
        pnl_live_uncertain(c,PNL_LIVE_RETURN,0);
    c->stage=5;c->remount_called=1;
    pnl_live_interrupts(0);status=pnl_live_mount();pnl_live_interrupts(0xc0u);
    c->remount_status=(uint32_t)status;
    if(status)pnl_live_uncertain(c,PNL_LIVE_REMOUNT,(uint32_t)status);
    /* Native mount owns the new drive object. Its address need not equal
     * the freed old one; refs, handles, locks and fixed registrations do. */
    if(pnl_live_validate(c,1,2,0))pnl_live_uncertain(c,PNL_LIVE_REMOUNT,c->detail);
    c->restored_verified=1;c->stage=6;
    pn_stage_note(PN_STAGE_DISPLAY_CAPTURE,0x4c560006u,c->drive);
    restore_scheduling(c);
}

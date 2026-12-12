/* SPDX-License-Identifier: MIT
 * Transient boot-display owner. No allocation, task, generic VFS callback or
 * permanent framebuffer. The native LCD allocator and copy implementation
 * retain their original calls. Verified blank startup presentations use the
 * original self-copy/cache-clean path while this owner still holds the frame.
 * All fixed callees are checked by builder.
 */
#include "pn_boot_display_handoff.h"
#include "pn_boot_animation.h"
#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define FRAME_WORDS (PNDA_FRAME_BYTES/4u)
#define LCD 0xc0000000u
#define TICKS 0x900d0024u
#define STATE 0x115364c8u
#define COMPACT __attribute__((target("thumb")))
struct pnda_native_state pnna_state;
static __attribute__((noinline)) uint32_t lock(void) {
    uint32_t old,masked;
    __asm__ volatile("mrs %0,cpsr":"=r"(old));masked=old|0xc0u;
    __asm__ volatile("msr cpsr_c,%0"::"r"(masked):"memory");return old;
}
static __attribute__((noinline)) void unlock(uint32_t old) {__asm__ volatile("msr cpsr_c,%0"::"r"(old):"memory");}
static __attribute__((noinline)) void drain(void) {uint32_t zero=0;__asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");}
static __attribute__((noinline)) void clean(uint32_t address,uint32_t bytes) {
    uint32_t end=(address+bytes+31u)&~31u;
    for(uint32_t p=address&~31u;p<end;p+=32u)
        __asm__ volatile("mcr p15,0,%0,c7,c10,1"::"r"(p):"memory");
    drain();
}
static COMPACT int ram(uint32_t p,uint32_t n) {
    return p>=0x10000000u && n<=0x02000000u && p-0x10000000u<=0x02000000u-n;
}
static COMPACT int overlap(uint32_t a,uint32_t n,uint32_t b,uint32_t z) {
    return a<b?b-a<n:a-b<z;
}
static COMPACT int screen(uint32_t frame,uint32_t control) {
    return !(frame&7u) && ram(frame,PNDA_FRAME_BYTES) &&
        R32(LCD+0x10u)==frame && R32(LCD+0x14u)==frame &&
        R32(LCD+0x18u)==control && (control&0xebfu)==0x82du &&
        (((R32(LCD)>>2)&63u)+1u)*16u==320u &&
        (R32(LCD+4u)&1023u)+1u==240u &&
        ((R32(LCD+8u)>>16)&1023u)+1u==320u;
}
/* Original 10006db8 enables LCD vertical-compare IRQ with ORR #0x3000.
 * Accept only that one-way transition for the same native frame and exact
 * captured timing words. Pixel format, power, enable and all other bits stay
 * equal; temporary/decoder ownership never uses this exception. */
static __attribute__((noinline)) int native_context(void);
static COMPACT int native_screen(void) {
    uint32_t control=R32(LCD+0x18u),previous=pnna_state.control;
    if(pnna_state.phase!=PNDA_NATIVE || !native_context())return 0;
    for(uint32_t i=0;i<4u;i++)if(R32(LCD+4u*i)!=pnna_state.timing[i])return 0;
    if(control!=previous && ((previous&0x3000u) || control!=(previous|0x3000u)))return 0;
    if(!screen(pnna_state.frame,control))return 0;
    if(control!=previous) {pnna_state.control=control;pnna_state.vcomp_updates++;}
    return 1;
}
static int native_context(void) {
    uint32_t control,ttbr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(ttbr));
    return (control&1u) && (ttbr&0xffffc000u)==0xa4004000u;
}
static void fatal(void) __attribute__((noreturn));
static void fatal(void) {
    ((void (*)(void))(uintptr_t)0x11534cd8u)();__builtin_unreachable();
}
static COMPACT int wait_ticks(uint32_t ticks) {
    uint32_t start=R32(TICKS)&65535u,last=start,stalled=0,budget=(ticks+1u)*4096u;
    while(budget--) {
        uint32_t now=R32(TICKS)&65535u;
        if(((start-now)&65535u)>=ticks)return 1;
        if(now==last) {if(++stalled>=4096u)return 0;}
        else {last=now;stalled=0;}
    }
    return 0;
}
static COMPACT __attribute__((noinline)) void stop_temporary(void) {
    /* This routine owns this exact powered frame, and is called before the
     * original LCD dispatcher can allocate or change display ownership. */
    if(!screen(PNDA_NATIVE_FRAME,pnna_state.control))fatal();
    R32(0x900f0020u)=0x100u;
    if(((int (*)(uint32_t,uint32_t))(uintptr_t)0x11534e0cu)(7u,0xeeu))fatal();
    if(!wait_ticks(492u))fatal();
    R32(LCD+0x18u)&=~0x800u;drain();
    if(!wait_ticks(3277u))fatal();
    R32(LCD+0x18u)&=~1u;drain();
}
static COMPACT void clear_temporary(void) {
    /* Never clear a buffer still scanned by a powered controller. This is
     * release of an explicit reserved owner, not a claim about heap freedom. */
    if((R32(LCD+0x18u)&0x801u)==0x801u && R32(LCD+0x10u)==PNDA_NATIVE_FRAME)fatal();
    for(uint32_t i=0;i<FRAME_WORDS;i++)R32(PNDA_NATIVE_FRAME+4u*i)=0xa7a7a7a7u;
    clean(PNDA_NATIVE_FRAME,PNDA_FRAME_BYTES);pnna_state.temporary_cleared=1u;
}
static COMPACT __attribute__((noinline)) int take_frame(uint32_t source,uint32_t control,uint32_t abi,uint32_t clock) {
    if(abi!=PNDA_ABI || source!=PNDA_DECODER_FRAME || pnna_state.phase ||
       (clock&65535u)>=PNBA_FRAMES || !screen(source,control))return 0;
    for(uint32_t i=0;i<FRAME_WORDS;i++)
        if(R32(PNDA_NATIVE_FRAME+4u*i)!=0xa7a7a7a7u)return 0;
    for(uint32_t i=0;i<FRAME_WORDS;i++)R32(PNDA_NATIVE_FRAME+4u*i)=R32(source+4u*i);
    pnna_state.frame=PNDA_NATIVE_FRAME;pnna_state.control=control;
    pnna_state.last_tick=clock>>16;pnna_state.animation_frame=clock&65535u;
    clean(PNDA_NATIVE_FRAME,PNDA_FRAME_BYTES);
    R32(LCD+0x10u)=PNDA_NATIVE_FRAME;R32(LCD+0x14u)=PNDA_NATIVE_FRAME;
    pnna_state.phase=PNDA_TEMPORARY;return 1;
}
int __attribute__((section(".text.entry")))
pnna_take(uint32_t source,uint32_t control,uint32_t abi,uint32_t clock) {
    uint32_t ctl,cpsr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(ctl));
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if((ctl&5u) || (cpsr&0xc0u)!=0xc0u)return 0;
    int result=take_frame(source,control,abi,clock);
    if(result)drain();
    return result;
}
/* Tail-called from the exact native LCD service entry. */
static COMPACT __attribute__((noinline)) void lcd_dispatch(void *device,void *request) {
    uint32_t old=lock(),opcode=ram((uint32_t)(uintptr_t)request,12u)?
        R32((uint32_t)(uintptr_t)request):0u;
    int on=opcode==1u || opcode==101u || opcode==1001u;
    int off=opcode==7u || opcode==100u || opcode==1007u;
    int temporary=pnna_state.phase==PNDA_TEMPORARY && on;
    if(pnna_state.phase==PNDA_TEMPORARY && (on || off)) {
        if(!native_context())fatal();
        stop_temporary();pnna_state.phase=PNDA_LCD_CALL;
        if(off) {
            clear_temporary();pnna_state.phase=PNDA_RELEASED;
            pnna_state.frame=0;pnna_state.release_count++;
        }
    } else if(pnna_state.phase==PNDA_NATIVE) {
        if(off) {
            pnna_state.phase=PNDA_RELEASED;pnna_state.frame=0;pnna_state.release_count++;
        }
    }
    unlock(old);
    ((void (*)(void *,void *))(uintptr_t)0x115343f0u)(device,request);
    if(!temporary) {
        old=lock();
        /* Queries neither allocate nor change the native LCD owner. Keep the
         * temporary frame alive until an actual on/off operation occurs. */
        if(pnna_state.phase==PNDA_TEMPORARY && !screen(PNDA_NATIVE_FRAME,pnna_state.control))fatal();
        if(pnna_state.phase==PNDA_NATIVE && !native_screen()) {
            pnna_state.phase=PNDA_RELEASED;pnna_state.frame=0;pnna_state.reason=2u;
        }
        unlock(old);return;
    }
    old=lock();uint32_t frame=R32(STATE+4u),control=R32(LCD+0x18u);
    int success=native_context() && ram((uint32_t)(uintptr_t)request,12u) &&
        !R32((uint32_t)(uintptr_t)request+8u) && R32(STATE+8u)==1u &&
        !R32(STATE+28u) && !overlap(frame,PNDA_FRAME_BYTES,PNDA_NATIVE_CODE,
                                 PNDA_NATIVE_FRAME_END-PNDA_NATIVE_CODE) &&
        screen(frame,control);
    if(success) {
        for(uint32_t i=0;i<FRAME_WORDS;i++)R32(frame+4u*i)=R32(PNDA_NATIVE_FRAME+4u*i);
        clean(frame,PNDA_FRAME_BYTES);pnna_state.frame=frame;pnna_state.control=control;
        /* Keep the timeline through native LCD allocation and panel waits. */
        for(uint32_t i=0;i<4u;i++)pnna_state.timing[i]=R32(LCD+4u*i);
        pnna_state.phase=PNDA_NATIVE;
        pnna_state.takeover_count++;
    } else {
        /* A failed native initialization must have stopped the controller.
         * Never release reserved storage while an unknown owner may scan it. */
        if(R32(LCD+0x18u)&0x801u)fatal();
        pnna_state.phase=PNDA_RELEASED;pnna_state.frame=0;pnna_state.reason=1u;
    }
    clear_temporary();unlock(old);
}
void pnna_lcd_dispatch(void *device,void *request) {lcd_dispatch(device,request);}
static COMPACT void release_copy(uint32_t reason) {
    pnna_state.phase=PNDA_RELEASED;pnna_state.frame=0;
    pnna_state.release_count++;pnna_state.reason=reason;
}
/* The original DISPLAY context is obtained from the literal at 10006d08.
 * Its backbuffer and size fields are initialized at 10006a90 and passed to
 * the original software-copy wrapper at 10006b9c. No arbitrary zero source
 * is allowed to retain display ownership. */
static COMPACT int native_backbuffer(uint32_t destination,uint32_t source,uint32_t bytes) {
    return bytes==PNDA_FRAME_BYTES && destination==pnna_state.frame &&
        R32(0x113cc344u)==0x113cc348u && R32(0x113cc34cu)==source &&
        R32(0x113cc354u)==PNDA_FRAME_BYTES && !(source&3u) &&
        ram(source,PNDA_FRAME_BYTES) &&
        !overlap(source,PNDA_FRAME_BYTES,destination,PNDA_FRAME_BYTES) &&
        !overlap(source,PNDA_FRAME_BYTES,PNDA_NATIVE_CODE,
                 PNDA_NATIVE_FRAME_END-PNDA_NATIVE_CODE) &&
        R32(STATE+4u)==destination && R32(STATE+8u)==1u && !R32(STATE+28u);
}
/* Called with interrupts masked by pnna_copy. Scan is fixed at one frame;
 * only the exact native DISPLAY context's still-blank initialization frame
 * may preserve this owner's existing pixels. The source is never changed. */
int COMPACT __attribute__((noinline))
pnna_before_copy(void *destination,const void *source,uint32_t bytes) {
    uint32_t dst=(uint32_t)(uintptr_t)destination,src=(uint32_t)(uintptr_t)source;
    if(pnna_state.phase!=PNDA_NATIVE || !bytes ||
       !overlap(dst,bytes,pnna_state.frame,PNDA_FRAME_BYTES))return 0;
    if(pnna_state.reason&0x80000000u){release_copy(6u);return 0;}
    if(!native_context() || !native_screen() || !native_backbuffer(dst,src,bytes)) {
        pnna_state.copy_refusals++;release_copy(4u);return 0;
    }
    for(uint32_t i=0;i<FRAME_WORDS;i++)if(R32(src+4u*i)) {
        pnna_state.content_handoffs++;release_copy(3u);return 0;
    }
    pnna_state.blank_copies++;return 1;
}
extern int pnna_original_copy(void *,const void *,uint32_t);
static COMPACT __attribute__((noinline)) int copy_frame(void *destination,const void *source,uint32_t bytes) {
    /* RELEASED is terminal for this boot. Keep the normal UI copy's original
     * interrupt state and avoid display/MMIO work after ownership ends. */
    if(pnna_state.phase==PNDA_RELEASED)
        return pnna_original_copy(destination,source,bytes);
    uint32_t old=lock();int preserve=pnna_before_copy(destination,source,bytes);
    if(!preserve) {
        /* The content/unknown-copy path already relinquished ownership when
         * necessary. Its original arguments and caller interrupt state stay
         * unchanged. */
        unlock(old);return pnna_original_copy(destination,source,bytes);
    }
    /* The exact original function explicitly supports destination==source.
     * It skips byte stores, executes its original whole-span cache clean and
     * drain, and returns its own result. Copying zeroes then clearing/drawing
     * the whole frame caused visible blank/partial frames during startup.
     * The original native backbuffer remains all-zero and untouched, so its
     * first real content still releases this owner on the next normal call. */
    int result=pnna_original_copy(destination,destination,bytes);
    if(result || !native_context() || !native_screen() ||
       !native_backbuffer((uint32_t)(uintptr_t)destination,(uint32_t)(uintptr_t)source,bytes))
        release_copy(5u);
    /* Keep the old blank_redraws ABI field; this path performs no redraw. */
    unlock(old);return result;
}
int pnna_copy(void *destination,const void *source,uint32_t bytes) {return copy_frame(destination,source,bytes);}
static COMPACT __attribute__((noinline)) void tick(void) {
    uint32_t old=lock();
    if(pnna_state.reason&0x80000000u)goto done;
    if(pnna_state.phase!=PNDA_TEMPORARY && pnna_state.phase!=PNDA_NATIVE)goto done;
    if(!native_context() || (pnna_state.phase==PNDA_NATIVE ? !native_screen() :
        !screen(pnna_state.frame,pnna_state.control)))goto done;
    pnna_state.io_calls++;
    uint32_t tick=R32(TICKS)&65535u;
    if(!pnba_advance(&pnna_state.last_tick,&pnna_state.animation_frame,tick))goto done;
    volatile uint16_t *pixels=(volatile uint16_t *)(uintptr_t)pnna_state.frame;
    pnba_pulse(pixels,PNBA_WIDTH,(pnna_state.control&0x100u)?PNBA_RGB565:PNBA_BGR565,
                pnna_state.animation_frame);
    clean(pnna_state.frame+PNBA_BAR_Y*PNBA_WIDTH*2u,PNBA_BAR_HEIGHT*PNBA_WIDTH*2u);
    pnna_state.updates++;
done:unlock(old);
}
void pnna_tick(void) {tick();}
static COMPACT __attribute__((noinline)) int error_frame(uint32_t error) {
    uint32_t old=lock();int result=0;
    if(!error || (pnna_state.phase!=PNDA_TEMPORARY && pnna_state.phase!=PNDA_NATIVE) ||
       !native_context() || (pnna_state.phase==PNDA_NATIVE ? !native_screen() :
       !screen(pnna_state.frame,pnna_state.control)))goto done;
    struct pnba_state render;
    render.pixels=(volatile uint16_t *)(uintptr_t)pnna_state.frame;
    render.stride=PNBA_WIDTH;render.owner=PNBA_OWNER_RUNTIME;
    render.format=(pnna_state.control&0x100u)?PNBA_RGB565:PNBA_BGR565;
    render.active=1u;render.updates=0u;
    result=pnba_error(&render,PNBA_OWNER_RUNTIME,error);
    if(result) {
        pnna_state.reason=0x80000000u;
        clean(pnna_state.frame+PNBA_BAR_Y*PNBA_WIDTH*2u,(170u-PNBA_BAR_Y)*PNBA_WIDTH*2u);
    }
done:unlock(old);return result;
}
int pnna_error(uint32_t error) {return error_frame(error);}

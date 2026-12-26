/* SPDX-License-Identifier: MIT
 * SRAM-only display during verified decoding. Panel ordering derives from
 * the retained original legacy backend; bounded SSP/clock checks match the
 * existing quiesce transaction. No original OS service survives this point.
 */
#include "pn_decoder_animation.h"
#include "pn_boot_display_handoff.h"
#include "pn_boot_animation.h"
#include "pn_legacy_lcd_context.h"
#include "pn_compressed.h"
#include "pn_compressed_launch.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"
#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define LCD 0xc0000000u
#define SSP 0x90040000u
#define CLOCK_FIELDS 0xc01ff1feu
#define POLLS 4096u
_Static_assert(PNDA_DECODER_FRAME>=PNCP_OUTPUT_END &&
               PNDA_DECODER_FRAME>=PN_BOOT_CONTEXT_DRAM+PN_BOOT_CONTEXT_BYTES &&
               PNDA_DECODER_FRAME+PNDA_FRAME_BYTES<PNCP_INPUT_BASE,"decoder display ownership");
static struct pnba_state render;
static uint32_t active,stage,screen_control;
static void drain(void) {uint32_t z=0;__asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(z):"memory");}
static uint32_t tick(void) {return R32(0x900d0024u)&65535u;}
static int wait_ticks(uint32_t duration) {
    uint32_t start=tick(),last=start,unchanged=0,budget=(duration+1u)*POLLS;
    while(budget--) {
        uint32_t now=tick();if(((start-now)&65535u)>=duration)return 1;
        if(now==last) {if(++unchanged>=POLLS)return 0;}
        else {last=now;unchanged=0;}
    }
    return 0;
}
static void checked_wait(uint32_t n) {if(!wait_ticks(n))pn_watchdog_reset_original();}
#ifndef PN_CX64_LCD
static uint32_t divide(uint32_t a,uint32_t b) {
    uint32_t q=0,r=0;
    for(unsigned n=0;n<32u;n++) {r=(r<<1)|(a>>31);a<<=1;q<<=1;if(r>=b){r-=b;q|=1u;}}
    return q;
}
struct panel {uint32_t clock,cpsr,scr;};
static int panel_prepare(struct panel *p) {
    uint32_t requested,current,budget=POLLS;
    do {requested=R32(0x900b0000u);current=R32(0x900b0024u);
        if(!((requested^current)&CLOCK_FIELDS))break;}while(--budget);
    if(!budget)return 0;
    uint32_t hz;
    if(current&0x100u)hz=48000000u>>((current>>30)+2u);
    else {
        uint32_t divisor=current&0xfeu,multiplier=(current>>15)&63u;
        if(!divisor || !multiplier)return 0;
        hz=divide(divide(6000000u*multiplier,divisor),((current>>12)&7u)+1u)>>1;
    }
    if(!hz)return 0;
    uint32_t best=0xffffffffu;p->cpsr=0;p->scr=0;p->clock=current;
    for(uint32_t c=2;c<=254u;c+=2u)for(uint32_t d=1;d<=256u;d++)
        if((uint64_t)1000000u*c*d>=hz) {
            uint32_t product=c*d;
            if(product<best){best=product;p->cpsr=c;p->scr=d-1u;}break;
        }
    return best!=0xffffffffu && !(((R32(0x900b0000u)^current)|
                                  (R32(0x900b0024u)^current))&CLOCK_FIELDS);
}
static int status(uint32_t mask,uint32_t value) {
    for(uint32_t n=POLLS;n;n--)if((R32(SSP+12u)&mask)==value)return 1;
    return 0;
}
static int panel_word(const struct panel *p,uint32_t command,uint32_t value) {
    if(command>255u || value>255u ||
       (((R32(0x900b0000u)^p->clock)|(R32(0x900b0024u)^p->clock))&CLOCK_FIELDS))return 0;
    uint32_t gate=R32(0x900b0018u),power=R32(0x900a0004u);
    R32(0x900b0018u)=gate&~1u;R32(0x900a0004u)=power&~0x800u;drain();
    uint32_t cr0=R32(SSP),cr1=R32(SSP+4u),prescale=R32(SSP+16u),imsc=R32(SSP+20u);
    int ok=!(cr1&2u) && !(R32(SSP+36u)&3u) && (R32(SSP+12u)&0x15u)==1u;
    if(ok) {
        R32(SSP+4u)=cr1&~7u;R32(SSP+20u)=imsc&~15u;
        R32(SSP+16u)=p->cpsr;R32(SSP)=0xcfu|(p->scr<<8);
        ok=status(2u,2u);
        if(ok) {
            R32(SSP+8u)=(command<<8)|value;R32(SSP+4u)=(cr1&~7u)|2u;
            /* An issued frame cannot be rolled back by disabling SSE. */
            if(!status(4u,4u))pn_watchdog_reset_original();
            (void)R32(SSP+8u);
            if(!status(0x11u,1u) || (R32(SSP+12u)&4u))pn_watchdog_reset_original();
        }
        R32(SSP+4u)&=~2u;R32(SSP)=cr0;R32(SSP+16u)=prescale;
        R32(SSP+20u)=imsc;R32(SSP+4u)=cr1;
    }
    R32(0x900a0004u)=(R32(0x900a0004u)&~0x800u)|(power&0x800u);
    R32(0x900b0018u)=(R32(0x900b0018u)&~1u)|(gate&1u);drain();return ok;
}
#endif
static uint32_t panel_stride(const struct pn_legacy_lcd_boot *p) {
    uint32_t stride=pn_lcd_stride(p->timing[0],p->timing[1],p->timing[2]);
#ifndef PN_CX64_LCD
    if(stride!=PNBA_WIDTH)return 0;
#endif
    return stride;
}
static int profile(const struct pn_legacy_lcd_boot *p) {
#if defined(PN_CX64_LCD) && defined(PN_CACHED_DECODE)
    /* This panel stays powered throughout takeover. The live CLCD timing
     * contract below is sufficient. Never issue CM SPI commands on a CX. */
    return p->valid==PN_LCD_BOOT_VALID_CLCD && panel_stride(p) &&
           (p->control&0xebfu)==0x82du;
#else
    if(p->magic!=PN_LCD_BOOT_MAGIC || p->version!=PN_LCD_BOOT_VERSION ||
       p->bytes!=PN_LCD_BOOT_BYTES || p->valid!=PN_LCD_BOOT_VALID_ALL ||
       pncp_crc32(p,124u)!=p->crc32 || p->width!=320u || p->height!=240u ||
       p->bpp!=16u || p->color!=1u || (p->control&0xebfu)!=0x82du ||
       !panel_stride(p) ||
       p->spi_count>PN_LCD_BOOT_SPI_PAIRS)return 0;
    for(uint32_t i=0;i<p->spi_count;i++)if(p->spi[i].command>255u || p->spi[i].value>255u)return 0;
    uint32_t lo=p->brightness_min,hi=p->brightness_max;
    if(lo>hi){uint32_t t=lo;lo=hi;hi=t;}
    return p->brightness_default>=lo && p->brightness_default<=hi;
#endif
}
#if defined(PN_CX64_LCD) || (defined(PN_PAIRED_DECODE) && defined(PN_LAUNCH_CM31_SERVICE))
#include <string.h>
static void live_base(uint32_t frame,uint32_t control) {
    drain();
    R32(LCD+16u)=frame;R32(LCD+20u)=frame;drain();
    /* PL111 fetches the new base at a frame boundary. Allow two 50 Hz
     * periods before reusing old pixels, even with display IRQs masked. */
    checked_wait(1311u);
    if(R32(LCD+16u)!=frame || R32(LCD+20u)!=frame || R32(LCD+24u)!=control)
        pn_watchdog_reset_original();
}
void pnda_move_input(uint32_t source,uint32_t bytes) {
    uint32_t control=R32(LCD+24u);
    if(!(control&0x801u)) {
        memmove((void *)PNCP_INPUT_BASE,(const void *)source,bytes);
        return;
    }
    const struct pn_legacy_lcd_boot *p=(const void *)(PN_BOOT_CONTEXT_SRAM+PN_LCD_BOOT_OFFSET);
    uint32_t old=R32(LCD+16u),ctl,cpsr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(ctl));
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if((ctl&5u) || (cpsr&0xc0u)!=0xc0u || !profile(p) || control!=p->control ||
       old<PNCP_OUTPUT_BASE || old>PNCP_INPUT_END-PNDA_FRAME_BYTES || (old&7u))
        pn_watchdog_reset_original();
    for(unsigned i=0;i<4u;i++)
        if(R32(LCD+i*4u)!=p->timing[i])pn_watchdog_reset_original();

    /* On CX prefer drawing at the final address. A source or scanout covering
     * it needs a temporary slot. At 8 MiB spacing a <16 MiB source and
     * one live frame can exclude at most four of the five CX slots. */
    uint32_t frame=PNDA_DECODER_FRAME;
#ifdef PN_CX64_LCD
    if ((frame+PNDA_FRAME_BYTES>source && frame<source+bytes) ||
        (frame+PNDA_FRAME_BYTES>old && frame<old+PNDA_FRAME_BYTES))
#endif
    {
        for(frame=PNCP_OUTPUT_BASE; frame<=PNCP_OUTPUT_END-PNDA_FRAME_BYTES;frame+=0x800000u)
            if((frame+PNDA_FRAME_BYTES<=source || frame>=source+bytes) &&
               (frame+PNDA_FRAME_BYTES<=old || frame>=old+PNDA_FRAME_BYTES))break;
        if(frame>PNCP_OUTPUT_END-PNDA_FRAME_BYTES)pn_watchdog_reset_original();
    }
    if(!pnba_begin(&render,(volatile uint16_t *)frame,76800u,panel_stride(p),
                   (control&0x100u)?PNBA_RGB565:PNBA_BGR565,PNBA_OWNER_DECODER,tick()))
        pn_watchdog_reset_original();
    (void)pnba_step(&render,PNBA_OWNER_DECODER,tick(),PNBA_STAGE_CLOSE_ORIGINAL,0,0);
    live_base(frame,control);
    /* Preserve memmove direction across chunk boundaries. */
    for(uint32_t done=0;source!=PNCP_INPUT_BASE && done<bytes;) {
        uint32_t count=bytes-done;
        if(count>131072u)count=131072u;
        uint32_t off=source<PNCP_INPUT_BASE?bytes-done-count:done;
        memmove((void *)(PNCP_INPUT_BASE+off),(const void *)(source+off),count);
        done+=count;
        (void)pnba_step(&render,PNBA_OWNER_DECODER,tick(),PNBA_STAGE_CLOSE_ORIGINAL,done,bytes);
    }
    if(frame!=PNDA_DECODER_FRAME) {
        memmove((void *)PNDA_DECODER_FRAME,(const void *)frame,PNDA_FRAME_BYTES);
        render.pixels=(volatile uint16_t *)PNDA_DECODER_FRAME;
        live_base(PNDA_DECODER_FRAME,control);
    }
    screen_control=control;active=1u;
}
#endif
int pnda_begin(void) {
#if defined(PN_CX64_LCD) || (defined(PN_PAIRED_DECODE) && defined(PN_LAUNCH_CM31_SERVICE))
    if(active) {
        pnda_progress(PN_STAGE_DECODE_HEADER,0,0);
        return 1;
    }
#endif
#ifdef PN_CX64_LCD
    /* CX must inherit an active panel. No fallback to 16-bit CM SPI. */
    return 0;
#else
    const struct pn_legacy_lcd_boot *p=(const void *)(PN_BOOT_CONTEXT_SRAM+PN_LCD_BOOT_OFFSET);
    uint32_t ctl,cpsr;struct panel panel;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(ctl));
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if(active || (ctl&5u) || (cpsr&0xc0u)!=0xc0u || !profile(p) ||
       R32(LCD+24u)!=(p->control&~0x801u) || !panel_prepare(&panel))return 0;
    if(!pnba_begin(&render,(volatile uint16_t *)PNDA_DECODER_FRAME,76800u,320u,
                   (p->control&0x100u)?PNBA_RGB565:PNBA_BGR565,PNBA_OWNER_DECODER,tick()))return 0;
    /* The copied image header/model has already been checked by the caller.
     * Put its ongoing input-validation stage in the frame before panel-on. */
    (void)pnba_step(&render,PNBA_OWNER_DECODER,tick(),PNBA_STAGE_CHECK_INPUT,0u,0u);
    /* The CM 3.1 colour panel path (102df8c0) leaves GPIO23 to the
     * platform. Keep the ordering barrier before the CLCD transaction. */
    drain();
    R32(LCD+24u)=0;
    for(uint32_t i=0;i<4;i++)R32(LCD+4u*i)=p->timing[i];
    R32(LCD+16u)=PNDA_DECODER_FRAME;R32(LCD+20u)=PNDA_DECODER_FRAME;
    R32(0x900f0020u)=0x100u;drain();checked_wait(328u);
    R32(LCD+24u)=(p->control&~0x800u)|1u;drain();checked_wait(33u);
    R32(LCD+24u)=p->control|0x801u;drain();checked_wait(33u);
    for(uint32_t i=0;i<p->spi_count;i++)
        if(!panel_word(&panel,p->spi[i].command,p->spi[i].value))pn_watchdog_reset_original();
    if(!panel_word(&panel,7u,0xefu) || !panel_word(&panel,0x30u,4u))pn_watchdog_reset_original();
    checked_wait(4916u);R32(0x900f0020u)=0x1ffu;checked_wait(4u);
    R32(0x900f0020u)=p->brightness;drain();
    screen_control=p->control;active=1u;return 1;
#endif
}
void pnda_progress(uint32_t current,uint32_t done,uint32_t total) {
    stage=current;
    if(!active)return;
    if(R32(LCD+16u)!=PNDA_DECODER_FRAME || R32(LCD+24u)!=screen_control)
        pn_watchdog_reset_original();
    uint32_t display_stage=0;
    if(current>=PN_STAGE_DECODE_HEADER && current<=PN_STAGE_PACKED_SHA)
        display_stage=PNBA_STAGE_CHECK_INPUT;
    else if(current==PN_STAGE_LZMA)display_stage=PNBA_STAGE_DECOMPRESS;
    else if(current==PN_STAGE_RAW_CRC || current==PN_STAGE_RAW_SHA)
        display_stage=PNBA_STAGE_VERIFY_OUTPUT;
    else if(current==PN_STAGE_DECODE_VERIFIED)display_stage=PNBA_STAGE_RUNTIME;
    else if(current==PN_STAGE_FINAL_COPY_READY)display_stage=PNBA_STAGE_START_SYSTEM;
    if(pnba_step(&render,PNBA_OWNER_DECODER,tick(),display_stage,done,total))drain();
}
void pnda_hash_progress(uint32_t done,uint32_t total) {pnda_progress(stage,done,total);}
int pnda_handoff(void) {
    if(!active)return 1;
    /* The complete output and runtime bindings have passed at this caller.
     * The native display owner copies this exact line and keeps it until UI. */
    pnda_progress(PN_STAGE_FINAL_COPY_READY,1u,1u);
#ifdef PN_CX64_LCD
    /* Leave this frame on the live controller. The CX runtime adopts it
     * directly before reclaiming the decoder gap. No CM fixed entry. */
    int result=1;
#else
    int result=((int (*)(uint32_t,uint32_t,uint32_t,uint32_t))(uintptr_t)PNDA_NATIVE_CODE)
                (PNDA_DECODER_FRAME,screen_control,PNDA_ABI,(render.last_tick<<16)|render.frame);
#endif
    if(result) {pnba_release(&render,PNBA_OWNER_DECODER);active=0;}
    return result;
}

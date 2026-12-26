/* SPDX-License-Identifier: MIT
 * Included only by the ordinary loader after its existing mapping helpers.
 * Nothing here changes CLCD/PWM/PMU state or assumes a fixed framebuffer.
 */
#include "boot_animation_memory.inc"
struct pnla_host {
    struct pnla_state state;
    uint32_t ram,scratch,payload,payload_bytes,stack_top;
    uint16_t *backup;
};
extern void pn_sram_discard_old_aliases(void);
static uint32_t animation_lock(void *owner) {
    uint32_t old,masked;(void)owner;
    __asm__ volatile("mrs %0,cpsr":"=r"(old));masked=old|0xc0u;
    __asm__ volatile("msr cpsr_c,%0"::"r"(masked):"memory");return old;
}
static void animation_unlock(void *owner,uint32_t old) {
    (void)owner;__asm__ volatile("msr cpsr_c,%0"::"r"(old):"memory");
}
static uint32_t animation_ticks(void *owner) {
    (void)owner;return *(const volatile uint32_t *)0x900d0024u;
}
static int animation_capture(void *owner,struct pnla_frame *frame) {
    struct pnla_host *h=owner;uint32_t control,domains,sp;
    if (!journal_mmio_mapping(0xc0000000u,h->ram) ||
        !journal_mmio_mapping(0x900d0000u,h->ram)) return 0;
    const volatile uint32_t *lcd=(const volatile uint32_t *)0xc0000000u;
    uint32_t cfg=lcd[6],fb=lcd[4],bytes=PNBA_WIDTH*PNBA_HEIGHT*2u;
    /* Same enabled, powered, single TFT 565 contract as capture_display.
     * BEBO/BEPO are conservatively unsupported; BGR is handled by renderer. */
    uint32_t stride=pn_lcd_stride(lcd[0],lcd[1],lcd[2]);
    if ((cfg&0xebfu)!=0x82du || !stride || pnba_storage_width(stride)!=PNBA_WIDTH ||
        (fb&3u) || !pn_range(fb,bytes,PN_RAM_BASE,h->ram) ||
        !pn_range((uint32_t)h->backup,bytes,PN_RAM_BASE,h->ram)) return 0;
    __asm__ volatile("mov %0,sp":"=r"(sp));
    if (h->stack_top<sp || h->stack_top-sp>65536u ||
        overlaps(fb,bytes,sp,h->stack_top-sp) ||
        overlaps(fb,bytes,(uint32_t)_start,(uint32_t)(__image_end-_start)) ||
        overlaps(fb,bytes,h->scratch,10240u) ||
        overlaps(fb,bytes,(uint32_t)h->backup,PNBA_WIDTH*PNBA_HEIGHT*2u) ||
        (h->payload && overlaps(fb,bytes,h->payload,h->payload_bytes))) return 0;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    __asm__ volatile("mrc p15,0,%0,c3,c0,0":"=r"(domains));
    uint32_t ttbr;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(ttbr));
    const struct anm_map map={h->ram,ttbr&0xffffc000u,domains,control&1u};
    uint32_t backup=(uint32_t)h->backup;
    if (!anm_init(&map) || !anm_identity(&map,fb,bytes) ||
        !anm_identity(&map,backup,bytes) || !anm_tables_away(&map,fb,backup,bytes) ||
        !anm_away(&map,sp,h->stack_top-sp,fb,backup,bytes) ||
        !anm_away(&map,(uint32_t)_start,(uint32_t)(__image_end-_start),fb,backup,bytes) ||
        !anm_away(&map,h->scratch,10240u,fb,backup,bytes) ||
        (h->payload && !anm_away(&map,h->payload,h->payload_bytes,fb,backup,bytes))) return 0;
    frame->pixels=(volatile uint16_t *)fb;frame->count=PNBA_WIDTH*PNBA_HEIGHT;
    /* PL111 RGB mode puts red at bits4:0. Bit8 swaps it to bits15:11,
     * which is the renderer's conventional PNBA_RGB565 representation. */
    frame->stride=stride;frame->format=(cfg&0x100u)?PNBA_RGB565:PNBA_BGR565;
    /* A VCOMP interrupt phase change leaves the pixel layout and owner
     * intact. Match the PL111 comparison used by the guest display. */
    frame->signature=cfg&~0x3000u;return 1;
}
static void animation_prepare(void *owner) {
    (void)owner;
    /* ARM926 VIVT: preserve dirty original bytes, then discard every old VA
     * alias atomically before drawing through the checked identity mapping.
     * The existing assembly helper performs no intervening memory store. */
    pn_sram_discard_old_aliases();
}
static void animation_publish(void *owner,volatile uint16_t *pixels,
                               uint32_t stride,uint32_t y,uint32_t rows) {
    (void)owner;
    if (pnba_columns(stride)) {
        /* The logical dirty strip spans part of every physical column. */
        for (unsigned x=0;x<PNBA_WIDTH;x++) {
            uint32_t first=(uint32_t)(pixels+x*stride+y)&~31u;
            uint32_t end=((uint32_t)(pixels+x*stride+y+rows)+31u)&~31u;
            for (uint32_t p=first;p<end;p+=32u)
                __asm__ volatile("mcr p15,0,%0,c7,c10,1"::"r"(p):"memory");
        }
        uint32_t zero=0;
        __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");
        return;
    }
    uint32_t first=(uint32_t)(pixels+y*stride)&~31u;
    uint32_t end=((uint32_t)(pixels+(y+rows)*stride)+31u)&~31u;
    for (uint32_t p=first;p<end;p+=32u)
        __asm__ volatile("mcr p15,0,%0,c7,c10,1"::"r"(p):"memory");
    uint32_t zero=0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");
}

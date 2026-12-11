/* SPDX-License-Identifier: MIT
 * Stage-one non-reclaiming CM24 font cache. All original font bytes remain.
 * The current native font and every active font renderer hold separate pins.
 * Unknown formats, unavailable caches and failed allocations use original bytes.
 */
#include <stdint.h>

struct font_entry {
    uint32_t address, pixels, bytes, row_table, height, stride, banks;
};
#include "font-directory.inc"

struct cache_slot {
    uint8_t *data;
    uint32_t capacity, font, borrows, current, valid, reserved;
};
struct cache_slot pnfc_slots[3];
/* These diagnostic counters do not control allocation or rendering. */
uint32_t pnfc_stats[16];
#define ST(n) pnfc_stats[n]
#define MALLOC ((void *(*)(uint32_t))0x10421120u)
#define CURRENT_FONT (*(volatile uint32_t *)0x1149321cu)
#define DEFAULT_POOL (*(volatile uint32_t *)0x11330390u)

static uint32_t protect(void) {
    uint32_t old, disabled;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(old), "=&r"(disabled) : : "memory");
    return old;
}
static void unprotect(uint32_t old) {
    __asm__ volatile("msr cpsr_c,%0" : : "r"(old) : "memory");
}
static uint32_t read_word(uint32_t a) { return *(volatile uint32_t *)a; }
static void write_word(uint32_t a, uint32_t v) { *(volatile uint32_t *)a = v; }
static int find_font(uint32_t address) {
    for (unsigned i=0;i<75;++i) if (font_directory[i].address==address) return (int)i;
    return -1;
}
static int owns(const struct cache_slot *s, uint32_t font) {
    return s->valid && s->font && font_directory[s->font-1].address==font &&
        read_word(font+0x94u)==(uint32_t)(uintptr_t)s->data-font;
}
static void restore_original(const struct cache_slot *s) {
    if (!s->valid || !s->font) return;
    const struct font_entry *f=&font_directory[s->font-1];
    /* Restore every bank row, then the native selected-bank override. d4/d8/dc
     * Unicode state is preserved exactly. No pointer into old cache is published
     * through the evicted record once this bounded critical section completes. */
    write_word(f->address+0x94u,f->pixels);
    uint32_t row=f->address+f->row_table, base=f->address+f->pixels;
    for (uint32_t i=0;i<f->height*f->banks;++i) write_word(row+4u*i,base+i*f->stride);
    uint32_t bank=read_word(f->address+0xdcu);
    if (bank<f->banks)
        for (uint32_t i=0;i<f->height;++i)
            write_word(row+4u*i,base+(bank*f->height+i)*f->stride);
    ++ST(7);
}

/* Called only after original SetFont validation/default-font selection. Returns
 * a temporary pin consumed by pnfc_setfont_finish after the original SetFont has
 * initialized the bitmap and installed the current port font. */
uint32_t pnfc_prepare(uint32_t font) {
    uint32_t irq=protect();
    ST(0)=0x31434650u; ++ST(1);
    int index=find_font(font);
    if (index<0) { ++ST(6); unprotect(irq); return 0; }
    const struct font_entry *f=&font_directory[index];
    for (unsigned i=0;i<3;++i) if (owns(&pnfc_slots[i],font)) {
        ++pnfc_slots[i].borrows; ++ST(2); unprotect(irq); return i+1u;
    }
    /* Preserve modified/custom records instead of assuming their original bitmap
     * still describes them. The original full backing is present in this phase. */
    if (read_word(font+0x94u)!=f->pixels ||
        (irq&31u)!=0x13u || !DEFAULT_POOL ||
        read_word(DEFAULT_POOL+0x14u)!=0x44594e41u) {
        ++ST(5); unprotect(irq); return 0;
    }
    unsigned first=index==0?0u:1u, end=index==0?1u:3u, chosen=3u;
    for (unsigned i=first;i<end;++i) {
        struct cache_slot *s=&pnfc_slots[i];
        if (!s->borrows && !s->current && !s->reserved) {
            chosen=i;
            if (!s->valid) break;
        }
    }
    if (chosen==3u) { ++ST(5); unprotect(irq); return 0; }
    struct cache_slot *s=&pnfc_slots[chosen];
    restore_original(s);
    s->valid=0; s->font=0; s->reserved=1; s->borrows=1;
    ++ST(3);
    unprotect(irq);
    /* Allocation and bitmap copying execute with the caller's original IRQ
     * state. Only metadata/ownership changes are in bounded critical sections. */
    if (!s->data) {
        s->capacity=chosen==0?638976u:253952u;
        s->data=MALLOC(s->capacity);
    }
    if (!s->data) {
        irq=protect(); s->reserved=0; s->borrows=0; ++ST(4);
        unprotect(irq); return 0;
    }
    const uint8_t *source=(const uint8_t *)(uintptr_t)(font+f->pixels);
    for (uint32_t i=0;i<f->bytes;++i) s->data[i]=source[i];
    irq=protect();
    s->font=(uint32_t)index+1u; s->valid=1; s->reserved=0;
    write_word(font+0x94u,(uint32_t)(uintptr_t)s->data-font);
    ST(8)+=f->bytes;
    unprotect(irq);
    return chosen+1u;
}

void pnfc_setfont_finish(uint32_t token) {
    uint32_t irq=protect(), font=CURRENT_FONT;
    for (unsigned i=0;i<3;++i) pnfc_slots[i].current=(uint32_t)owns(&pnfc_slots[i],font);
    ST(12)=font;
    if (token) {
        if (token<=3u && pnfc_slots[token-1u].borrows) --pnfc_slots[token-1u].borrows;
        else ++ST(11);
    }
    unprotect(irq);
}

uint32_t pnfc_draw_enter(void) {
    uint32_t irq=protect(), font=CURRENT_FONT;
    ++ST(9);
    for (unsigned i=0;i<3;++i) if (owns(&pnfc_slots[i],font)) {
        ++pnfc_slots[i].borrows;
        uint32_t active=pnfc_slots[0].borrows+pnfc_slots[1].borrows+pnfc_slots[2].borrows;
        if (active>ST(10)) ST(10)=active;
        unprotect(irq); return i+1u;
    }
    unprotect(irq); return 0;
}

void pnfc_draw_leave(uint32_t token) {
    uint32_t irq=protect();
    if (token) {
        if (token<=3u && pnfc_slots[token-1u].borrows) --pnfc_slots[token-1u].borrows;
        else ++ST(11);
    }
    unprotect(irq);
}

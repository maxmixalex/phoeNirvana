/* SPDX-License-Identifier: MIT
 * Original project artwork. No TI bitmap, font or brand graphic is embedded.
 * The 160x7 region and whitespace follow the small native loading indicator.
 */
#include "pn_boot_animation.h"

/* Five columns, seven bits per column; only our wordmark and error digits. */
static const uint8_t glyphs[][5] = {
    {0x7c,0x14,0x14,0x14,0x08}, /* p */
    {0x7f,0x04,0x04,0x04,0x78}, /* h */
    {0x38,0x44,0x44,0x44,0x38}, /* o */
    {0x38,0x54,0x54,0x54,0x18}, /* e */
    {0x7f,0x02,0x04,0x08,0x7f}, /* N */
    {0x00,0x44,0x7d,0x40,0x00}, /* i */
    {0x7c,0x08,0x04,0x04,0x08}, /* r */
    {0x1c,0x20,0x40,0x20,0x1c}, /* v */
    {0x20,0x54,0x54,0x54,0x78}, /* a */
    {0x7c,0x08,0x04,0x04,0x78}, /* n */
    {0x3e,0x51,0x49,0x45,0x3e}, /* 0 */
    {0x00,0x42,0x7f,0x40,0x00},
    {0x42,0x61,0x51,0x49,0x46},
    {0x21,0x41,0x45,0x4b,0x31},
    {0x18,0x14,0x12,0x7f,0x10},
    {0x27,0x45,0x45,0x45,0x39},
    {0x3c,0x4a,0x49,0x49,0x30},
    {0x01,0x71,0x09,0x05,0x03},
    {0x36,0x49,0x49,0x49,0x36},
    {0x06,0x49,0x49,0x29,0x1e},
    {0x7e,0x11,0x11,0x11,0x7e}, /* A */
    {0x7f,0x49,0x49,0x49,0x36},
    {0x3e,0x41,0x41,0x41,0x22},
    {0x7f,0x41,0x41,0x22,0x1c},
    {0x7f,0x49,0x49,0x49,0x41},
    {0x7f,0x09,0x09,0x09,0x01}
};
static const uint8_t wordmark[] = {0,1,2,3,4,5,6,7,8,9,8};

/* The two callers have quotient at most128: frame*128/43 and a masked
 * 16-bit elapsed count/1311. Eight fixed steps avoid an external div helper. */
static unsigned small_quotient(uint32_t value,uint32_t divisor) {
    unsigned quotient=0;
    for(unsigned bit=128u;bit;bit>>=1) {
        uint32_t product=divisor*bit;
        if(value>=product) {value-=product;quotient|=bit;}
    }
    return quotient;
}

/* Exact floor(done*160/total) for done<=total, without a 64-bit division
 * helper in the small nonrelocating ARM PRG. Keep remainder<total after
 * each multiply/add; subtraction comparisons avoid intermediate overflow. */
static unsigned progress_width(uint32_t done,uint32_t total) {
    uint32_t quotient=0,remainder=0;
    for (unsigned bit=128u;bit;bit>>=1) {
        quotient<<=1;
        if (remainder>=total-remainder) {remainder-=total-remainder;++quotient;}
        else remainder+=remainder;
        if (PNBA_BAR_WIDTH&bit) {
            if (remainder>=total-done) {remainder-=total-done;++quotient;}
            else remainder+=done;
        }
    }
    return quotient;
}

static uint16_t color(const struct pnba_state *s, uint16_t rgb) {
    return s->format == PNBA_BGR565 ?
        (uint16_t)((rgb & 0x07e0u) | ((rgb & 31u) << 11) | ((rgb >> 11) & 31u)) : rgb;
}
static void letter(struct pnba_state *s, unsigned glyph, unsigned x, unsigned y,
                   unsigned scale, uint16_t rgb) {
    const uint16_t c = color(s,rgb);
    for (unsigned col=0; col<5; ++col)
        for (unsigned row=0; row<7; ++row)
            if (glyphs[glyph][col] & (1u<<row))
                for (unsigned dy=0; dy<scale; ++dy)
                    for (unsigned dx=0; dx<scale; ++dx)
                        s->pixels[(y+row*scale+dy)*s->stride+x+col*scale+dx]=c;
}
static void bar(struct pnba_state *s, unsigned width, unsigned indeterminate) {
    unsigned position = small_quotient(s->frame*128u,43u);
    for (unsigned y=0; y<PNBA_BAR_HEIGHT; ++y) {
        for (unsigned x=0; x<PNBA_BAR_WIDTH; ++x) {
            uint16_t c=0x0000u;
            if (s->error) c=0xb904u;
            else if (indeterminate) {
                if (x>=position && x<position+32u) {
                    unsigned d=x-position;
                    unsigned intensity=d<16u ? d+1u : 32u-d;
                    c=(uint16_t)(((12u+intensity*2u)<<5) | (10u+intensity));
                }
            } else if (x<width) c=0x04bfu;
            s->pixels[(PNBA_BAR_Y+y)*s->stride+PNBA_BAR_X+x]=color(s,c);
        }
    }
    ++s->updates;
}
int pnba_begin(struct pnba_state *s, volatile uint16_t *pixels, size_t count,
               uint32_t stride, uint32_t format, uint32_t owner, uint32_t tick) {
    if (!s || !pixels || ((uintptr_t)pixels & 1u) || stride<PNBA_WIDTH ||
        stride>4096u || format>PNBA_BGR565 || owner<1u || owner>3u ||
        count<(size_t)stride*PNBA_HEIGHT ||
        (uintptr_t)pixels>UINTPTR_MAX-(size_t)stride*PNBA_HEIGHT*sizeof(uint16_t)) return 0;
    if (s->active) return 0; /* No implicit takeover of a live owner. */
    s->pixels=pixels;s->stride=stride;s->owner=owner;s->format=format;
    s->last_tick=tick&0xffffu;s->frame=0;s->stage=0;s->error=0;s->updates=0;s->active=1;
    for (unsigned y=0; y<PNBA_HEIGHT; ++y)
        for (unsigned x=0; x<PNBA_WIDTH; ++x) pixels[y*stride+x]=0;
    for (unsigned i=0; i<sizeof(wordmark); ++i)
        letter(s,wordmark[i],95u+i*12u,89u,2u,0xe73cu);
    bar(s,0,1);
    return 1;
}
int pnba_step(struct pnba_state *s, uint32_t owner, uint32_t tick,
              uint32_t stage, uint32_t done, uint32_t total) {
    if (!s || !s->active || s->owner!=owner || s->error || (total && done>total)) return 0;
    tick&=0xffffu;
    unsigned elapsed=(s->last_tick-tick)&0xffffu; /* Down-counter, modulo wrap. */
    if (s->stage==stage && elapsed<PNBA_FRAME_TICKS) return 0;
    if (elapsed>=PNBA_FRAME_TICKS) {
        s->frame+=small_quotient(elapsed,PNBA_FRAME_TICKS); /* at most43+49 */
        if(s->frame>=44u)s->frame-=44u;
        if(s->frame>=44u)s->frame-=44u;
    }
    s->last_tick=tick;s->stage=stage;
    unsigned width=0;
    if (total) width=progress_width(done,total);
    bar(s,width,!total);
    return 1;
}
int pnba_error(struct pnba_state *s, uint32_t owner, uint32_t error) {
    if (!s || !s->active || s->owner!=owner || !error) return 0;
    s->error=error;
    bar(s,0,0);
    for (unsigned y=137; y<144; ++y)
        for (unsigned x=135; x<184; ++x) s->pixels[y*s->stride+x]=0;
    letter(s,24u,128u,137u,1u,0xe73cu); /* E followed by the exact hex code. */
    for (unsigned i=0; i<8; ++i) letter(s,10u+((error>>(28u-i*4u))&15u),136u+i*6u,137u,1u,0xe73cu);
    return 1;
}
void pnba_release(struct pnba_state *s, uint32_t owner) {
    if (s && s->active && s->owner==owner) { s->active=0;s->pixels=0; }
}

/* SPDX-License-Identifier: MIT
 * Original project artwork. No TI bitmap, font or brand graphic is distributed
 * in this source. Authorized local builds may include a verified private font.
 * The 160x7 region and whitespace follow the small native loading indicator.
 */
#include "pn_boot_animation.h"
#include "pn_boot_logo.h"
#ifdef PN_BOOT_FONT_HEADER
#include PN_BOOT_FONT_HEADER
#endif
#ifdef PNBA_COMPACT
/* Only the native display module uses Thumb helpers; the external display
 * hooks and CP15/CPSR code remain ARM. No runtime region is enlarged. */
#pragma GCC target("thumb")
#endif

/* Small fallback glyphs are used only for explicit error codes. */
static const uint8_t glyphs[][5] = {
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
    {0x7f,0x09,0x09,0x09,0x01},
    {0x3e,0x41,0x41,0x41,0x3e}, /* O */
    {0x7f,0x09,0x09,0x09,0x06}, /* P */
    {0x7f,0x09,0x19,0x29,0x46}, /* R */
    {0x46,0x49,0x49,0x49,0x31}, /* S */
    {0x01,0x01,0x7f,0x01,0x01}, /* T */
    {0x3f,0x40,0x40,0x40,0x3f}, /* U */
    {0x7f,0x40,0x40,0x40,0x40}, /* L */
    {0x3e,0x41,0x49,0x49,0x7a}, /* G */
    {0x00,0x41,0x7f,0x41,0x00}, /* I */
    {0x7f,0x02,0x04,0x08,0x7f}  /* N */
};

/* Callers have quotient at most255. Eight fixed steps avoid an external
 * division helper in the small nonrelocating native display module. */
static unsigned small_quotient(uint32_t value,uint32_t divisor) {
    unsigned quotient=0;
    for(unsigned bit=128u;bit;bit>>=1) {
        uint32_t product=divisor*bit;
        if(value>=product) {value-=product;quotient|=bit;}
    }
    return quotient;
}

unsigned pnba_advance(uint32_t *last_tick,uint32_t *frame,uint32_t tick) {
    unsigned elapsed=(*last_tick-tick)&0xffffu;
    unsigned frames=small_quotient(elapsed,PNBA_FRAME_TICKS);
    if (frames) {
        /* Consume only complete intervals. Resetting last_tick to tick would
         * slow the animation whenever callbacks arrive between frame edges. */
        *last_tick=(*last_tick-frames*PNBA_FRAME_TICKS)&0xffffu;
        *frame+=frames; /* at most43+40, since elapsed is 16 bits. */
        if (*frame>=PNBA_FRAMES) *frame-=PNBA_FRAMES;
    }
    return frames;
}

static uint16_t color(uint32_t format, uint16_t rgb) {
    return format == PNBA_BGR565 ?
        (uint16_t)((rgb & 0x07e0u) | ((rgb & 31u) << 11) | ((rgb >> 11) & 31u)) : rgb;
}
static void letter(struct pnba_state *s, unsigned glyph, unsigned x, unsigned y,
                   unsigned scale, uint16_t rgb) {
    const uint16_t c = color(s->format,rgb);
    for (unsigned col=0; col<5; ++col)
        for (unsigned row=0; row<7; ++row)
            if (glyphs[glyph][col] & (1u<<row))
                for (unsigned dy=0; dy<scale; ++dy)
                    for (unsigned dx=0; dx<scale; ++dx)
                        s->pixels[pnba_index(s->stride,x+col*scale+dx,y+row*scale+dy)]=c;
}
void pnba_pulse(volatile uint16_t *pixels, uint32_t stride, uint32_t format,
                uint32_t sequence) {
    /* Bounded even if the diagnostic sequence counter wraps. No divide
     * helper, extra framebuffer or retained animation state is needed. */
    for (uint32_t divisor=PNBA_FRAMES<<26; divisor>=PNBA_FRAMES; divisor>>=1)
        if (sequence>=divisor) sequence-=divisor;
    /* Independent procedural artwork: a thin rounded rail and a blue glow
     * that grows, crosses it, contracts, then returns in the other direction.
     * These shapes use no proprietary bitmap or per-pixel reference table.
     * The 44-frame trajectory follows the native reference's bidirectional
     * motion; the project's timer period remains independently specified. */
    unsigned reverse=sequence>=PNBA_FRAMES/2u;
    if (reverse) sequence-=PNBA_FRAMES/2u;
    static const uint8_t growth[]={2,5,10,21,31,42,52};
    unsigned edge=sequence<11u?sequence:21u-sequence;
    unsigned width=edge<sizeof growth?growth[edge]:62u;
    unsigned head=sequence<3u ? sequence*sequence+3u*sequence+3u :
                  sequence<15u ? 13u+(sequence-2u)*12u : 157u;
    unsigned tail=head-width+1u,peak=192u+(width<32u?width:32u)*2u;
    for (unsigned x=0; x<PNBA_BAR_WIDTH; ++x) {
        unsigned position=reverse?159u-x:x,intensity=0;
        if (position>=tail && position<=head) {
            unsigned t=small_quotient(((position-tail)*2u+1u)*128u,width);
            intensity=t<192u?small_quotient(t*4u,3u):256u-((t-192u)>>2);
            intensity=(intensity*peak)>>8;
        }
        for (unsigned y=0; y<PNBA_BAR_HEIGHT; ++y) {
            uint16_t c=0;
            if (y>=2u && y<=4u && x>=2u && x<=157u) {
                unsigned v=y==3u?intensity:(intensity*236u)>>8;
                unsigned r=5u+((6u*v)>>8),g=11u+((30u*v)>>8),b=5u+((21u*v)>>8);
                if (y!=3u && (x==2u || x==157u)) {r>>=1;g>>=1;b>>=1;}
                c=color(format,(uint16_t)((r<<11)|(g<<5)|b));
            }
            pixels[pnba_index(stride,PNBA_BAR_X+x,PNBA_BAR_Y+y)]=c;
        }
    }
}
int pnba_logo(volatile uint16_t *pixels, uint32_t stride) {
    unsigned x=0,y=0;
    for (unsigned i=0; i<sizeof(pn_logo_runs); ++i) {
        unsigned token=pn_logo_runs[i],count=(token&15u)+1u;
        if (count==16u) count+=pn_logo_runs[++i];
        uint16_t shade=pn_logo_gray[token>>4]; /* Neutral in RGB and BGR565. */
        while (count--) {
            if (y>=PNBA_LOGO_HEIGHT) return 0;
            pixels[pnba_index(stride,PNBA_LOGO_X+x,PNBA_LOGO_Y+y)]=shade;
            if (++x==PNBA_LOGO_WIDTH) {x=0;++y;}
        }
    }
    if (x || y!=PNBA_LOGO_HEIGHT) return 0;
    return 1;
}
int pnba_begin(struct pnba_state *s, volatile uint16_t *pixels, size_t count,
               uint32_t stride, uint32_t format, uint32_t owner, uint32_t tick) {
    if (!s || !pixels || ((uintptr_t)pixels & 1u) || pnba_storage_width(stride)<PNBA_WIDTH ||
        stride>4096u || format>PNBA_BGR565 || owner<1u || owner>3u ||
        count<(size_t)pnba_storage_width(stride)*PNBA_HEIGHT ||
        (uintptr_t)pixels>UINTPTR_MAX-(size_t)pnba_storage_width(stride)*PNBA_HEIGHT*sizeof(uint16_t)) return 0;
    if (s->active) return 0; /* No implicit takeover of a live owner. */
    s->pixels=pixels;s->stride=stride;s->owner=owner;s->format=format;
    s->last_tick=tick&0xffffu;s->frame=0;s->stage=0;s->error=0;s->updates=0;s->active=1;
    for (unsigned y=0; y<PNBA_HEIGHT; ++y)
        for (unsigned x=0; x<PNBA_WIDTH; ++x) pixels[y*pnba_storage_width(stride)+x]=0;
    if(!pnba_logo(pixels,stride))return 0;
    pnba_pulse(pixels,stride,format,0);s->updates=1;
    return 1;
}
#ifdef PN_BOOT_FONT_HEADER
_Static_assert(PN_BOOT_FONT_HEIGHT==PNBA_TEXT_HEIGHT && PNBA_STAGE_COUNT<100u,
               "private boot font and bounded stage numbering differ");
/* The ordinary Launcher is a position-independent PRG with no writable
 * globals. A string table of pointers would require .data.rel.ro fixups.
 * Bounded NUL-terminated names need no pointer relocation. */
/* The native owner starts at Mount. Keep all sixteen IDs in the
 * shared header, but store only its five reachable strings in this ELF. */
#ifdef PNBA_NATIVE_CAPTIONS
#define PNBA_OMIT_PRE_NATIVE
#define PNBA_FIRST_CAPTION PNBA_STAGE_MOUNT_FILES
#else
#define PNBA_FIRST_CAPTION 1u
#endif
static const char stage_names[]=
#define PN_BOOT_STAGE(name, text) text "\0"
#include "pn_boot_stages.def"
#undef PN_BOOT_STAGE
#undef PNBA_OMIT_PRE_NATIVE
;
static unsigned number(char *text,unsigned used,unsigned value) {
    unsigned tens=small_quotient(value,10u);
    if(tens)text[used++]=(char)('0'+tens);
    text[used++]=(char)('0'+value-tens*10u);return used;
}
int pnba_caption(volatile uint16_t *pixels,uint32_t stride,uint32_t stage) {
    char text[64];unsigned used=0,width=0;
    const char *name=stage_names;
    unsigned total=PNBA_STAGE_COUNT;
#if defined(PN_DISK_FAMILY) && !defined(PN_DECODE_ANIMATION)
    if((stage>>16)==1u||(stage>>16)==2u){
        name=(stage>>16)==1u?"Creating disk":"Checking disk";
        total=(stage>>8)&255u;
        stage&=255u;
        if(!total||total>80u||stage>total)return 0;
    }else
#endif
    {
        if(stage<PNBA_FIRST_CAPTION || stage>PNBA_STAGE_COUNT)return 0;
        for(uint32_t index=PNBA_FIRST_CAPTION;index<stage;index++){
            while(*name)++name;
            ++name;
        }
    }
    while(*name) {
        if(used>=sizeof(text)-13u)return 0;
        text[used++]=*name++;
    }
    text[used++]=' ';text[used++]='(';
    used=number(text,used,stage);text[used++]='/';
    used=number(text,used,total);text[used++]=')';
    text[used++]='.';text[used++]='.';text[used++]='.';
    for(unsigned i=0;i<used;++i) {
        unsigned c=(unsigned char)text[i];
        if(c<32u || c>126u || pn_boot_font_map[c-32u]==255u)return 0;
        width+=pn_boot_font_glyphs[pn_boot_font_map[c-32u]].advance;
    }
    if(width>PNBA_WIDTH-2u)return 0;
    /* One small line in the existing owner's frame. Glyph advances, signed
     * bearings and all 13 original rows are kept without scaling or smoothing. */
    for(unsigned y=0;y<PNBA_TEXT_HEIGHT;++y)
        for(unsigned x=0;x<PNBA_WIDTH;++x)pixels[pnba_index(stride,x,PNBA_TEXT_Y+y)]=0;
    unsigned pen=(PNBA_WIDTH-width)/2u;
    for(unsigned i=0;i<used;++i) {
        const struct pn_boot_glyph *g=&pn_boot_font_glyphs[pn_boot_font_map[(unsigned char)text[i]-32u]];
        int left=(int)pen+g->bearing;
        for(unsigned y=0;y<PNBA_TEXT_HEIGHT;++y)
            for(unsigned x=0;x<g->width;++x)
                if(g->rows[y]&(0x80u>>x)) {
                    int pixel=left+(int)x;
                    if(pixel>=0 && pixel<(int)PNBA_WIDTH)
                        pixels[pnba_index(stride,(unsigned)pixel,PNBA_TEXT_Y+y)]=0xffffu;
                }
        pen+=g->advance;
    }
    return 1;
}
#endif
int pnba_step(struct pnba_state *s, uint32_t owner, uint32_t tick,
              uint32_t stage, uint32_t done, uint32_t total) {
    if (!s || !s->active || s->owner!=owner || s->error || (total && done>total)) return 0;
    unsigned advanced=pnba_advance(&s->last_tick,&s->frame,tick);
    if (s->stage==stage && !advanced) return 0;
    int changed=PNBA_DIRTY_BAR;
#ifdef PN_BOOT_FONT_HEADER
    if(s->stage!=stage && pnba_caption(s->pixels,s->stride,stage))changed|=PNBA_DIRTY_TEXT;
#endif
    s->stage=stage;
    /* The same loading animation spans all boot phases. A hash/decode byte
     * count describes just one stage, not the progress of the whole boot. */
    pnba_pulse(s->pixels,s->stride,s->format,s->frame);
    ++s->updates;
    return changed;
}
static void stop_text(struct pnba_state *s,const char *text,unsigned x,unsigned y) {
    static const char extra[]="OPRSTULGIN";
    for(;*text;++text,x+=6u) {
        if(*text==' ')continue;
        unsigned glyph;
        if(*text>='A' && *text<='F')glyph=10u+(unsigned)(*text-'A');
        else {
            for(glyph=0;glyph<10u && extra[glyph]!=*text;++glyph){}
            if(glyph==10u)continue;
            glyph+=16u;
        }
        letter(s,glyph,x,y,1u,0xe73cu);
    }
}
#ifdef PN_CX_RETAINED
void pnba_mount_line(struct pnba_state *s, uint32_t count, uint32_t renewals) {
    for (unsigned y=154; y<161; ++y)
        for (unsigned x=130; x<190; ++x)
            s->pixels[pnba_index(s->stride,x,y)]=0;
    if (!count) return;
    stop_text(s,"S",130,154);
    letter(s,6,136,154,1,0xe73c);
    letter(s,2,142,154,1,0xe73c);
    for (unsigned i=0; i<4; i++)
        letter(s,(count>>(12-i*4))&15,154+i*6,154,1,0xe73c);
    letter(s,renewals&15,184,154,1,0xe73c);
}
#endif
int pnba_error(struct pnba_state *s, uint32_t owner, uint32_t error) {
    if (!s || !s->active || s->owner!=owner || !error) return 0;
    s->error=error;
#ifdef PN_CX_RETAINED
    /* A failed return is painted over live guest menus, not a black splash. */
    if ((error >> 16u) == 0x5254u)
        for (unsigned y=PNBA_BAR_Y; y<170u; ++y)
            for (unsigned x=0; x<PNBA_WIDTH; ++x)
                s->pixels[pnba_index(s->stride,x,y)]=0;
#endif
    for (unsigned y=0; y<PNBA_BAR_HEIGHT; ++y)
        for (unsigned x=0; x<PNBA_BAR_WIDTH; ++x)
            s->pixels[pnba_index(s->stride,PNBA_BAR_X+x,PNBA_BAR_Y+y)]=color(s->format,0xb904u);
    ++s->updates;
    for (unsigned y=134; y<170; ++y)
        for (unsigned x=y<PNBA_TEXT_Y+PNBA_TEXT_HEIGHT?0u:79u;
             x<(y<PNBA_TEXT_Y+PNBA_TEXT_HEIGHT?PNBA_WIDTH:239u); ++x)
            s->pixels[pnba_index(s->stride,x,y)]=0;
#ifdef PN_CX_RETAINED
    if ((error >> 16u) == 0x5254u)
        stop_text(s,"RETURN STOPPED",118u,136u);
    else
#endif
        stop_text(s,"STARTUP STOPPED",118u,136u);
    letter(s,14u,128u,148u,1u,0xe73cu); /* E followed by the exact hex code. */
    for (unsigned i=0; i<8; ++i) letter(s,(error>>(28u-i*4u))&15u,136u+i*6u,148u,1u,0xe73cu);
#ifdef PN_CX_RETAINED
    if ((error >> 16u) == 0x5254u)
        stop_text(s,"PRESS RESET",127u,160u);
    else
#endif
        stop_text(s,"RESTART ORIGINAL OS",103u,160u);
    return 1;
}
void pnba_release(struct pnba_state *s, uint32_t owner) {
    if (s && s->active && s->owner==owner) { s->active=0;s->pixels=0; }
}

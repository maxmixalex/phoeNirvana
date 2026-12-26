/* SPDX-License-Identifier: MIT
 * Actual renderer/session code with explicit host display/cache/IRQ fixtures.
 * No MMIO, firmware, framebuffer screenshot or guest qualification. */
#include "pn_launcher_animation.h"
#include "pn_legacy_lcd_context.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

struct fixture {
    uint32_t mask,tick,locks,unlocks,captures,prepares,publishes;
    uint32_t last_y,last_rows;
    int available,changed,columns;
    uint16_t guard0[16],pixels[320*240],guard1[16],backup[320*240];
};
static uint32_t lock(void *p) {
    struct fixture *f=p;uint32_t old=f->mask;f->mask=0xc0;++f->locks;return old;
}
static void unlock(void *p,uint32_t old) {
    struct fixture *f=p;assert(f->mask==0xc0);f->mask=old;++f->unlocks;
}
static uint32_t ticks(void *p) {return ((struct fixture *)p)->tick;}
static int capture(void *p,struct pnla_frame *out) {
    struct fixture *f=p;assert(f->mask==0xc0);++f->captures;
    if (!f->available) return 0;
    out->pixels=f->pixels;out->count=320*240;out->stride=f->columns?240:320;
    out->format=PNBA_RGB565;out->signature=(uint32_t)f->changed;return 1;
}
static void prepare(void *p) {
    struct fixture *f=p;assert(f->mask==0xc0);assert(f->prepares==f->publishes);++f->prepares;
}
static void publish(void *p,volatile uint16_t *pixels,uint32_t stride,uint32_t y,uint32_t rows) {
    struct fixture *f=p;assert(f->mask==0xc0);assert(pixels==f->pixels && stride==(f->columns?240u:320u));
    assert(f->prepares==f->publishes+1 && rows && y+rows<=240);
    ++f->publishes;f->last_y=y;f->last_rows=rows;
}
static void initialize(struct fixture *f,struct pnla_state *s) {
    memset(f,0,sizeof(*f));memset(s,0,sizeof(*s));f->mask=0x80;f->tick=65500;f->available=1;
    for(unsigned i=0;i<16;i++)f->guard0[i]=f->guard1[i]=0xa59b;
}
static void preserved(const struct fixture *f) {
    assert(f->locks==f->unlocks && f->mask==0x80);
    for(unsigned i=0;i<16;i++)assert(f->guard0[i]==0xa59b && f->guard1[i]==0xa59b);
}
static void released(const struct pnla_state *s) {
    assert(!s->render.active && !s->render.pixels && !s->frame.pixels &&
           !s->frame.count && !s->frame.stride && !s->frame.format &&
           !s->frame.signature && !s->ops && !s->owner && !s->backup);
}
int main(void) {
    struct fixture f;struct pnla_state s;
    const struct pnla_ops ops={lock,unlock,ticks,capture,prepare,publish};
    initialize(&f,&s);assert(pnla_begin(&s,&ops,&f,f.backup,320*240));
    assert(f.publishes==1 && f.last_y==0 && f.last_rows==240);
    assert(!pnla_begin(&s,&ops,&f,f.backup,320*240)); /* Never reacquire a live owner. */
    pnla_progress(&s,PNLA_PAYLOAD_READ,128,65536);assert(f.publishes==2);
#ifdef PN_BOOT_FONT_HEADER
    assert(f.last_y==PNBA_BAR_Y && f.last_rows==PNBA_TEXT_Y+PNBA_TEXT_HEIGHT-PNBA_BAR_Y);
#else
    assert(f.last_y==PNBA_BAR_Y && f.last_rows==PNBA_BAR_HEIGHT);
#endif
    pnla_progress(&s,PNLA_PAYLOAD_READ,4096,65536);assert(f.publishes==2);
    f.tick-=PNBA_FRAME_TICKS;pnla_progress(&s,PNLA_PAYLOAD_READ,32768,65536);
    assert(f.publishes==3 && f.last_y==120 && f.last_rows==7);
    uint16_t old[320*240];memcpy(old,f.pixels,sizeof old);
    pnla_progress(&s,PNLA_PAYLOAD_READ,65537,65536);assert(!memcmp(old,f.pixels,sizeof old));
    pnla_failure(&s,0xa5);assert(f.publishes==4 && f.last_y==120 && f.last_rows==50);
    f.tick-=PNBA_FRAME_TICKS;pnla_progress(&s,PNLA_CONTAINER,100,100);assert(f.publishes==4);
    pnla_release(&s);released(&s);
    unsigned calls=f.locks;pnla_progress(&s,PNLA_HANDOFF,1,1);pnla_failure(&s,7);
    assert(f.locks==calls);preserved(&f);
    initialize(&f,&s);f.available=0;assert(!pnla_begin(&s,&ops,&f,f.backup,320*240));
    assert(!f.prepares && !f.publishes);preserved(&f);released(&s);
    initialize(&f,&s);assert(pnla_begin(&s,&ops,&f,f.backup,320*240));f.changed=1;
    memcpy(old,f.pixels,sizeof old);pnla_progress(&s,PNLA_CONTAINER,0,100);
    assert(!s.render.active && f.publishes==1 && !memcmp(old,f.pixels,sizeof old));preserved(&f);
    initialize(&f,&s);assert(pnla_begin(&s,&ops,&f,f.backup,320*240));f.available=0;
    pnla_failure(&s,9);assert(!s.render.active && f.publishes==1);preserved(&f);
    initialize(&f,&s);
    for(unsigned i=0;i<320*240;i++)f.pixels[i]=(uint16_t)(i^0x5a69u);
    memcpy(old,f.pixels,sizeof old);assert(pnla_begin(&s,&ops,&f,f.backup,320*240));
    pnla_progress(&s,PNLA_CONTAINER,50,100);pnla_restore(&s);
    assert(!memcmp(old,f.pixels,sizeof old));released(&s);
    preserved(&f);
    initialize(&f,&s);assert(!pnla_begin(&s,&ops,&f,f.pixels,320*240));
    assert(!f.prepares && !f.publishes);preserved(&f);released(&s);
    assert(!pnla_begin(&s,&ops,&f,0,320*240));
    assert(!pnla_begin(&s,&ops,&f,f.backup,320*240-1));
    assert(!f.prepares && !f.publishes);preserved(&f);
    /* Logical 320 x 240 on both panels. One uses 240-word columns even
     * though TIM0.PPL still reports 320 on the original driver. */
    assert(pn_lcd_stride(0x2632014c,0x0402093f,0x00ef7800)==240);
    assert(pn_lcd_stride(14u<<2,319,239u<<16)==240);
    assert(!pn_lcd_stride(19u<<2,319,319u<<16));
    assert(pn_lcd_stride(19u<<2,239,319u<<16)==320);
    static struct fixture portrait;
    struct pnla_state t;
    initialize(&f,&s);initialize(&portrait,&t);portrait.columns=1;
    for(unsigned i=0;i<320*240;i++)portrait.pixels[i]=old[i]=(uint16_t)(i+197u);
    assert(pnla_begin(&s,&ops,&f,f.backup,320*240));
    assert(pnla_begin(&t,&ops,&portrait,portrait.backup,320*240));
    for(unsigned phase=0;phase<3;phase++) {
        if(phase==1) {
            pnla_progress(&s,PNLA_CONTAINER,59,100);
            pnla_progress(&t,PNLA_CONTAINER,59,100);
        }
        if(phase==2) {pnla_failure(&s,0xf0123u);pnla_failure(&t,0xf0123u);}
        for(unsigned y=0;y<240;y++)for(unsigned x=0;x<320;x++)
            assert(f.pixels[y*320+x]==portrait.pixels[x*240+y]);
    }
    pnla_restore(&t);pnla_restore(&s);
    assert(!memcmp(old,portrait.pixels,sizeof old));preserved(&portrait);
    /* Counter wrap is observed, never polled or treated as a delay. */
    initialize(&f,&s);f.tick=400;assert(pnla_begin(&s,&ops,&f,f.backup,320*240));
    f.tick=(400-PNBA_FRAME_TICKS)&65535u;pnla_progress(&s,0,0,0);
    assert(f.publishes==2);preserved(&f);
    puts("launcher animation: cadence, progress, power/owner loss, cache order, release and guards passed");
    return 0;
}

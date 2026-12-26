/* SPDX-License-Identifier: MIT */
#include "pn_launcher_animation.h"

static int current(struct pnla_state *s) {
    struct pnla_frame f;
    if (!s->ops->capture(s->owner,&f) || f.pixels!=s->frame.pixels ||
        f.count!=s->frame.count || f.stride!=s->frame.stride ||
        f.format!=s->frame.format || f.signature!=s->frame.signature) {
        pnba_release(&s->render,PNBA_OWNER_LAUNCHER);
        return 0;
    }
    return 1;
}
int pnla_begin(struct pnla_state *s,const struct pnla_ops *ops,void *owner,
                uint16_t *backup,size_t backup_count) {
    if (!s || s->render.active || !ops || !ops->lock || !ops->unlock ||
        !ops->ticks || !ops->capture || !ops->prepare || !ops->publish ||
        !backup || ((uintptr_t)backup&1u) || backup_count<PNBA_WIDTH*PNBA_HEIGHT ||
        (uintptr_t)backup>UINTPTR_MAX-PNBA_WIDTH*PNBA_HEIGHT*2u) return 0;
    s->ops=ops;s->owner=owner;
    uint32_t mask=ops->lock(owner);
    int ok=ops->capture(owner,&s->frame);
    if (ok) {
        /* Reject renderer arguments before cache work or any pixel store. */
        const struct pnla_frame *f=&s->frame;
        ok=f->pixels && !((uintptr_t)f->pixels&1u) && pnba_storage_width(f->stride)>=PNBA_WIDTH &&
           f->stride<=4096u && f->format<=PNBA_BGR565 &&
           f->count>=(size_t)pnba_storage_width(f->stride)*PNBA_HEIGHT &&
           (uintptr_t)f->pixels<=UINTPTR_MAX-(size_t)pnba_storage_width(f->stride)*PNBA_HEIGHT*2u;
        if (ok) ok=(uintptr_t)backup+PNBA_WIDTH*PNBA_HEIGHT*2u<=(uintptr_t)f->pixels ||
                   (uintptr_t)f->pixels+(size_t)pnba_storage_width(f->stride)*PNBA_HEIGHT*2u<=(uintptr_t)backup;
    }
    if (ok) {
        ops->prepare(owner);
        for(unsigned y=0;y<PNBA_HEIGHT;y++)
            for(unsigned x=0;x<PNBA_WIDTH;x++)
                backup[y*PNBA_WIDTH+x]=s->frame.pixels[y*pnba_storage_width(s->frame.stride)+x];
        s->backup=backup;
        ok=pnba_begin(&s->render,s->frame.pixels,s->frame.count,s->frame.stride,
                      s->frame.format,PNBA_OWNER_LAUNCHER,ops->ticks(owner));
        if (ok) ops->publish(owner,s->frame.pixels,s->frame.stride,0,PNBA_HEIGHT);
    }
    ops->unlock(owner,mask);
    if (!ok) pnla_release(s);
    return ok;
}
void pnla_progress(struct pnla_state *s,uint32_t stage,uint32_t done,uint32_t total) {
    if (!s || !s->render.active || s->render.error || (total && done>total)) return;
    const struct pnla_ops *ops=s->ops;
    uint32_t mask=ops->lock(s->owner);
    if (current(s)) {
        uint32_t tick=ops->ticks(s->owner)&0xffffu;
        if (s->render.stage!=stage || ((s->render.last_tick-tick)&0xffffu)>=PNBA_FRAME_TICKS) {
            ops->prepare(s->owner);
            /* During a native filesystem wait the desktop can redraw into
             * the same scanout. Its contents are now stale even though the
             * mapping is unchanged. Our bar always has a lit centre and a
             * black margin. Repair the plate only if that pattern is gone. */
            const struct pnla_frame *f=&s->frame;
            unsigned x=PNBA_BAR_X+PNBA_BAR_WIDTH/2u;
            int repair=f->pixels[pnba_index(f->stride,x,PNBA_BAR_Y)] ||
                       !f->pixels[pnba_index(f->stride,x,PNBA_BAR_Y+PNBA_BAR_HEIGHT/2u)];
            if (repair) {
                uint32_t frame=s->render.frame,last=s->render.last_tick;
                pnba_release(&s->render,PNBA_OWNER_LAUNCHER);
                pnba_begin(&s->render,f->pixels,f->count,f->stride,f->format,PNBA_OWNER_LAUNCHER,last);
                s->render.frame=frame;
            }
            int changed=pnba_step(&s->render,PNBA_OWNER_LAUNCHER,tick,stage,done,total);
            if (repair)
                ops->publish(s->owner,f->pixels,f->stride,0,PNBA_HEIGHT);
            else if (changed)
                ops->publish(s->owner,s->frame.pixels,s->frame.stride,PNBA_BAR_Y,
                    changed&PNBA_DIRTY_TEXT?PNBA_TEXT_Y+PNBA_TEXT_HEIGHT-PNBA_BAR_Y:PNBA_BAR_HEIGHT);
        }
    }
    ops->unlock(s->owner,mask);
}
void pnla_failure(struct pnla_state *s,uint32_t error) {
    if (!s || !s->render.active || !error) return;
    const struct pnla_ops *ops=s->ops;uint32_t mask=ops->lock(s->owner);
    if (current(s)) {
        ops->prepare(s->owner);
        if (pnba_error(&s->render,PNBA_OWNER_LAUNCHER,error))
            ops->publish(s->owner,s->frame.pixels,s->frame.stride,PNBA_BAR_Y,170u-PNBA_BAR_Y);
    }
    ops->unlock(s->owner,mask);
}
void pnla_release(struct pnla_state *s) {
    if (s) {
        pnba_release(&s->render,PNBA_OWNER_LAUNCHER);
        s->frame.pixels=0;s->frame.count=0;s->frame.stride=0;
        s->frame.format=0;s->frame.signature=0;
        s->ops=0;s->owner=0;s->backup=0;
    }
}
void pnla_restore(struct pnla_state *s) {
    if (s && s->render.active && s->backup) {
        const struct pnla_ops *ops=s->ops;uint32_t mask=ops->lock(s->owner);
        if (current(s)) {
            ops->prepare(s->owner);
            for(unsigned y=0;y<PNBA_HEIGHT;y++)
                for(unsigned x=0;x<PNBA_WIDTH;x++)
                    s->frame.pixels[y*pnba_storage_width(s->frame.stride)+x]=s->backup[y*PNBA_WIDTH+x];
            ops->publish(s->owner,s->frame.pixels,s->frame.stride,0,PNBA_HEIGHT);
        }
        ops->unlock(s->owner,mask);
    }
    pnla_release(s);
}

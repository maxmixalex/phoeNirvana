/* SPDX-License-Identifier: MIT */
#ifndef PN_LAUNCHER_ANIMATION_H
#define PN_LAUNCHER_ANIMATION_H
#include "pn_boot_animation.h"

/* Synchronous, borrowed original framebuffer. The platform capture callback
 * checks current display power, mapping, bounds and writable ownership while
 * IRQ/FIQ are masked. No callback may allocate, wait, do file I/O or power on
 * a display. prepare/publish provide coherent CPU-to-controller visibility. */
struct pnla_frame {
    volatile uint16_t *pixels;
    size_t count;
    uint32_t stride, format, signature;
};
struct pnla_ops {
    uint32_t (*lock)(void *);
    void (*unlock)(void *,uint32_t);
    uint32_t (*ticks)(void *);
    int (*capture)(void *,struct pnla_frame *);
    void (*prepare)(void *);
    void (*publish)(void *,volatile uint16_t *,uint32_t,uint32_t,uint32_t);
};
struct pnla_state {
    struct pnba_state render;
    struct pnla_frame frame;
    const struct pnla_ops *ops;
    void *owner;
    uint16_t *backup;
};
enum pnla_stage {
    PNLA_PREPARE=PNBA_STAGE_LOAD_IMAGE, PNLA_PAYLOAD_READ=PNBA_STAGE_LOAD_IMAGE,
    PNLA_PAYLOAD_HASH=PNBA_STAGE_VERIFY_IMAGE, PNLA_CONTAINER=PNBA_STAGE_VIRTUAL_DISK,
    PNLA_MEMORY=PNBA_STAGE_MEMORY, PNLA_DISPLAY=PNBA_STAGE_DISPLAY,
    PNLA_HANDOFF=PNBA_STAGE_CLOSE_ORIGINAL
};
/* State must be zero-initialized by its stack owner. No global mutable state,
 * event handler, persistent hook or ownership survives pnla_release. */
int pnla_begin(struct pnla_state *,const struct pnla_ops *,void *,uint16_t *,size_t);
void pnla_progress(struct pnla_state *,uint32_t,uint32_t,uint32_t);
void pnla_failure(struct pnla_state *,uint32_t);
/* Restore the borrowed frame only if its original identity is still active.
 * The caller may then free its compact320x240 backup and show the OS dialog. */
void pnla_restore(struct pnla_state *);
void pnla_release(struct pnla_state *);
#endif

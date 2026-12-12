/* SPDX-License-Identifier: MIT */
#include "pn_boot_animation.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    enum { STRIDE=328, COUNT=STRIDE*240, GUARD=32 };
    uint16_t *allocation=malloc((COUNT+2*GUARD)*sizeof(uint16_t));
    uint16_t *old=malloc(COUNT*sizeof(uint16_t));
    assert(allocation && old);
    for (unsigned i=0;i<COUNT+2*GUARD;i++) allocation[i]=0xface;
    uint16_t *p=allocation+GUARD;
    struct pnba_state s={0};
    assert(!pnba_begin(&s,p,COUNT-1,STRIDE,0,1,100));
    assert(!pnba_begin(&s,p,COUNT,319,0,1,100));
    assert(!pnba_begin(&s,p,COUNT,STRIDE,2,1,100));
    assert(!pnba_begin(&s,(void *)(UINTPTR_MAX-1),COUNT,STRIDE,0,1,100));
    for (unsigned i=0;i<COUNT+2*GUARD;i++) assert(allocation[i]==0xface);
    assert(pnba_begin(&s,p,COUNT,STRIDE,0,1,100));
    assert(!pnba_begin(&s,p,COUNT,STRIDE,0,2,100));
    for (unsigned y=0;y<240;y++) for (unsigned x=320;x<STRIDE;x++) assert(p[y*STRIDE+x]==0xface);
    memcpy(old,p,COUNT*sizeof(uint16_t));
    assert(!pnba_step(&s,2,65000,1,0,0));
    assert(!pnba_step(&s,1,65000,0,0,0)); /* Only636 ticks across the wrap. */
    assert(!memcmp(old,p,COUNT*sizeof(uint16_t)));
    assert(!pnba_step(&s,1,(100u-PNBA_FRAME_TICKS+1u)&65535u,0,0,0));
    assert(pnba_step(&s,1,(100u-PNBA_FRAME_TICKS)&65535u,0,0,0));
    for (unsigned y=0;y<240;y++) for (unsigned x=0;x<STRIDE;x++)
        if (!(y>=120 && y<127 && x>=79 && x<239)) assert(p[y*STRIDE+x]==old[y*STRIDE+x]);
    assert(pnba_step(&s,1,62000,2,UINT32_MAX/2u,UINT32_MAX));
    memcpy(old,p,COUNT*sizeof(uint16_t));
    /* Stage counts must not replace the pulse with a solid progress bar. */
    pnba_pulse(old,STRIDE,PNBA_RGB565,s.frame);
    assert(!memcmp(old,p,COUNT*sizeof(uint16_t)));
    memcpy(old,p,COUNT*sizeof(uint16_t));
    assert(!pnba_step(&s,1,60000,2,3,2));
    assert(!memcmp(old,p,COUNT*sizeof(uint16_t)));
    assert(pnba_error(&s,1,0x80000012u));
    memcpy(old,p,COUNT*sizeof(uint16_t));
    assert(!pnba_step(&s,1,58000,3,0,0));
    assert(!memcmp(old,p,COUNT*sizeof(uint16_t)));
    pnba_release(&s,2);assert(s.active);
    pnba_release(&s,1);assert(!s.active && !s.pixels);
    assert(!pnba_step(&s,1,56000,4,1,1));
    assert(!memcmp(old,p,COUNT*sizeof(uint16_t)));
    assert(pnba_begin(&s,p,COUNT,STRIDE,PNBA_BGR565,3,100));
    assert(pnba_step(&s,3,100,1,1,1));
    pnba_pulse(old,STRIDE,PNBA_RGB565,s.frame);
    for(unsigned y=120;y<127;y++) for(unsigned x=79;x<239;x++) {
        uint16_t rgb=old[y*STRIDE+x];
        assert(p[y*STRIDE+x]==(uint16_t)((rgb&0x07e0)|((rgb&31)<<11)|((rgb>>11)&31)));
    }
    pnba_release(&s,3);assert(pnba_begin(&s,p,COUNT,STRIDE,PNBA_RGB565,1,100));
    /* Frequent stage changes retain fractional time rather than repeatedly
     * restarting the clock. Compare against independently accumulated time. */
    uint32_t ticks=100u,elapsed=0;
    for(unsigned n=0;n<100;n++) {
        ticks=(ticks-501u)&65535u;elapsed+=501u;
        assert(pnba_step(&s,1,ticks,n+1u,n,100));
        assert(s.frame==(elapsed/PNBA_FRAME_TICKS)%PNBA_FRAMES);
        assert(s.last_tick==((100u-(elapsed/PNBA_FRAME_TICKS)*PNBA_FRAME_TICKS)&65535u));
    }
    /* Sparse calls catch up once; a long callback is not a slow-motion frame. */
    uint32_t previous=s.frame,previous_tick=s.last_tick;
    assert(pnba_step(&s,1,(previous_tick-7u*PNBA_FRAME_TICKS-71u)&65535u,101u,0,0));
    assert(s.frame==(previous+7u)%PNBA_FRAMES);
    assert(s.last_tick==((previous_tick-7u*PNBA_FRAME_TICKS)&65535u));
    assert(!pnba_step(&s,1,(s.last_tick-71u)&65535u,101u,0,0));
    for (unsigned i=0;i<GUARD;i++) assert(allocation[i]==0xface && allocation[GUARD+COUNT+i]==0xface);
    printf("PASS: bounds, RGB/BGR565, timer wrap, fractional cadence, delayed callback catch-up, continuous pulse, error stop and ownership\n");
    free(old);free(allocation);return 0;
}

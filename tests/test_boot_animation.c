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
    for (unsigned y=120;y<127;y++) for (unsigned x=0;x<160;x++)
        assert(p[y*STRIDE+79+x]==(x<79 ? 0x04bf : 0));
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
    const uint16_t rgb=0x04bf;
    assert(p[120*STRIDE+79]==(uint16_t)((rgb&0x07e0)|((rgb&31)<<11)|((rgb>>11)&31)));
    pnba_release(&s,3);assert(pnba_begin(&s,p,COUNT,STRIDE,PNBA_RGB565,1,100));
    uint32_t random=0x71f350a9u;
    for(unsigned n=0;n<1000;n++) {
        random=random*1664525u+1013904223u;uint32_t total=random|1u;
        random=random*1664525u+1013904223u;
        uint32_t done=n%3u==0?total:(n%3u==1?0:random%total);
        assert(pnba_step(&s,1,100,n+1u,done,total));
        unsigned width=(unsigned)(((uint64_t)done*160u)/total);
        for(unsigned x=0;x<160;x++)assert(p[120*STRIDE+79+x]==(x<width?0x04bf:0));
    }
    for (unsigned i=0;i<GUARD;i++) assert(allocation[i]==0xface && allocation[GUARD+COUNT+i]==0xface);
    printf("PASS: bounds, stride padding, RGB/BGR565, counter wrap, cadence, real progress overflow, error stop and ownership handoff\n");
    free(old);free(allocation);return 0;
}

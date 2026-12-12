/* SPDX-License-Identifier: MIT */
#include "pn_capacity_bind.h"
#include <stddef.h>

static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void put(uint8_t *p,uint32_t n) {
    for(unsigned i=0;i<4;i++) {p[i]=(uint8_t)n;n>>=8;}
}
static int equal(const uint8_t *a,const uint8_t *b,uint32_t n) {
    uint32_t d=0;while(n--)d|=*a++^*b++;return d==0;
}
static int uuid(const uint8_t *p) {
    unsigned n=0;for(unsigned i=0;i<16;i++)n|=p[i];return n!=0;
}
static int separate(const void *a,uint32_t an,const void *b,uint32_t bn) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&
           (x+an<=y||y+bn<=x);
}
static int extent(uint32_t offset,uint32_t bytes,uint32_t image_bytes) {
    return !(offset&3u)&&offset>=PNCB_REGION_START&&offset<=PNCB_REGION_END-bytes&&
           offset<=image_bytes-bytes;
}
static int identity_extent(uint32_t offset,uint32_t image_bytes) {
#ifdef PN_LAUNCH_NEST
    /* Mirror the builder's fixed two-bank ownership check. This build is
     * admitted only for that exact image, and a 24-byte identity may never
     * cross a private page. The descriptor and template remain byte-pinned. */
    if(image_bytes!=
#ifdef PN_LAUNCH_BROWSER
       PNCB_BROWSER_IMAGE_BYTES
#else
       PNCB_NEST_IMAGE_BYTES
#endif
       ||(offset&3u)||
       offset>image_bytes-24u||(offset>>12)!=((offset+23u)>>12))return 0;
    return (offset>=PNCB_NEST_PRIMARY_START&&offset<=PNCB_NEST_PRIMARY_END-24u)||
           (offset>=PNCB_NEST_TAIL_START&&offset<=PNCB_NEST_TAIL_END-24u);
#else
    return extent(offset,24,image_bytes);
#endif
}
static int overlap(uint32_t a,uint32_t an,uint32_t b,uint32_t bn) {
    return a<b ? b-a<an : a-b<bn;
}
int pncb_apply(void *image,uint32_t bytes,const struct pncb_layout *l,
               const uint8_t identity[32]) {
    uint8_t *p=image;uint32_t sectors,identity_at;
    /* This also forbids the caller's descriptor/identity from being destroyed
     * by the publication stores. The two immutable inputs may overlap. */
    if(bytes<PNCB_REGION_START+24u||bytes>0x1800000u||
       !separate(image,bytes,l,sizeof(*l))||!separate(image,bytes,identity,32))
        return PNCB_ARGUMENT;
    if(l->magic!=PNCB_MAGIC||l->version!=PNCB_VERSION||l->image_bytes!=bytes||
       !uuid(l->template_identity)||word(l->template_identity+16)!=1||
       word(l->template_identity+20)!=8192u) return PNCB_LAYOUT;
    sectors=word(identity+16);
    if(!uuid(identity)||(sectors!=8192u&&sectors!=16384u&&sectors!=24576u&&sectors!=32768u)||
       word(identity+20)!=22528u+2048u*sectors||word(identity+24)!=1||word(identity+28))
        return PNCB_IDENTITY;
    identity_at=l->resident_identity_offset;
    if(!identity_extent(identity_at,bytes))return PNCB_LAYOUT;
    for(unsigned i=0;i<3;i++) {
        uint32_t at=l->sector_offsets[i];
        if(!extent(at,4,bytes)||overlap(at,4,identity_at,24))return PNCB_LAYOUT;
        for(unsigned j=0;j<i;j++)if(overlap(at,4,l->sector_offsets[j],4))return PNCB_LAYOUT;
    }
    /* All guards precede all stores. These values are not inferred from an
     * arbitrary address search: the build-time descriptor pins ELF symbols. */
    if(!equal(p+identity_at,l->template_identity,24))return PNCB_TEMPLATE;
    for(unsigned i=0;i<3;i++)if(word(p+l->sector_offsets[i])!=8192u)return PNCB_TEMPLATE;
    for(unsigned i=0;i<16;i++)p[identity_at+i]=identity[i];
    put(p+identity_at+16,1);put(p+identity_at+20,sectors);
    for(unsigned i=0;i<3;i++)put(p+l->sector_offsets[i],sectors);
    return PNCB_OK;
}

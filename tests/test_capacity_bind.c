#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "../src/boot_storage/pn_capacity_bind.h"

static void put(uint8_t *p,uint32_t n) {memcpy(p,&n,4);}
static uint32_t word(const uint8_t *p) {uint32_t n;memcpy(&n,p,4);return n;}
static void reset(uint8_t *p,const struct pncb_layout *l) {
    memset(p,0x71,l->image_bytes);
    memcpy(p+l->resident_identity_offset,l->template_identity,24);
    for(unsigned i=0;i<3;i++)put(p+l->sector_offsets[i],8192);
}
int main(void) {
    const uint32_t n=PNCB_REGION_END;
    struct pncb_layout l={PNCB_MAGIC,PNCB_VERSION,n,
        {PNCB_REGION_START+8,PNCB_REGION_START+64,0x16c3f00},PNCB_REGION_START+4096,{1,2,3}};
    uint8_t id[32]={4,5,6},*p=malloc(n),*before=malloc(n);assert(p&&before);
    put(l.template_identity+16,1);put(l.template_identity+20,8192);
    put(id+24,1);
    for(uint32_t s=8192;s<=32768;s+=8192) {
        reset(p,&l);memcpy(before,p,n);put(id+16,s);put(id+20,22528+2048*s);
        assert(pncb_apply(p,n,&l,id)==0);
        for(unsigned i=0;i<3;i++)assert(word(p+l.sector_offsets[i])==s);
        assert(!memcmp(p+l.resident_identity_offset,id,16));
        assert(word(p+l.resident_identity_offset+16)==1);
        assert(word(p+l.resident_identity_offset+20)==s);
        for(uint32_t i=0;i<n;i++) {
            int changed=i>=l.resident_identity_offset&&i<l.resident_identity_offset+24;
            for(unsigned j=0;j<3;j++)changed|=i>=l.sector_offsets[j]&&i<l.sector_offsets[j]+4;
            if(!changed)assert(p[i]==before[i]);
        }
        memcpy(before,p,n);assert(pncb_apply(p,n,&l,id)==PNCB_TEMPLATE);assert(!memcmp(p,before,n));
    }
    reset(p,&l);memcpy(before,p,n);
    put(id+20,0);assert(pncb_apply(p,n,&l,id)==PNCB_IDENTITY);assert(!memcmp(p,before,n));
    put(id+20,22528+2048*32768);put(id+28,1);
    assert(pncb_apply(p,n,&l,id)==PNCB_IDENTITY);assert(!memcmp(p,before,n));put(id+28,0);
    for(unsigned j=0;j<3;j++) {
        struct pncb_layout bad=l;bad.sector_offsets[j]=l.resident_identity_offset;
        assert(pncb_apply(p,n,&bad,id)==PNCB_LAYOUT);assert(!memcmp(p,before,n));
        bad=l;bad.sector_offsets[j]=n-2;
        assert(pncb_apply(p,n,&bad,id)==PNCB_LAYOUT);assert(!memcmp(p,before,n));
        p[l.sector_offsets[j]]^=1;memcpy(before,p,n);
        assert(pncb_apply(p,n,&l,id)==PNCB_TEMPLATE);assert(!memcmp(p,before,n));
        reset(p,&l);memcpy(before,p,n);
    }
    assert(pncb_apply(p,n,(void *)(p+0x100),id)==PNCB_ARGUMENT);
    assert(pncb_apply(p,n,&l,p+0x100)==PNCB_ARGUMENT);
    assert(pncb_apply(NULL,n,&l,id)==PNCB_ARGUMENT);
    assert(pncb_apply(p,n,NULL,id)==PNCB_ARGUMENT);
    assert(!memcmp(p,before,n));
    free(before);free(p);puts("capacity binding: four presets, exact write set, malformed/overlap refusal PASS");
}

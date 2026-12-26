/* SPDX-License-Identifier: MIT */
#include "pn_nest_retained.h"
static uint32_t crc(const struct pnnest_retained *r) {
    const uint8_t *p=(const uint8_t *)r;uint32_t c=~0u;
    for(uint32_t i=0;i<sizeof(*r);i++) {
        c^=i>=24&&i<32?0:p[i];
        for(uint32_t j=0;j<8;j++)c=(c>>1)^(0xedb88320u&((uint32_t)0-(c&1)));
    }
    return ~c;
}
int pnnest_retained_valid(const struct pnnest_retained *r,uint32_t epoch) {
    return r&&epoch==PNNEST_RETAINED_EPOCH&&r->magic==PNNEST_RETAINED_MAGIC&&
        r->version==1&&r->bytes==sizeof(*r)&&r->epoch==epoch&&!r->reserved&&
        r->source_crc==r->handoff.crc32&&r->commit==(PNNEST_RETAINED_MAGIC^r->crc32)&&
        r->crc32==crc(r)&&r->handoff.reserved==1&&
        pnnest_handoff_valid(&r->handoff,PNNEST_BOOT_CONTEXT_BYTES,PNNEST_STOCK_SIGNATURE);
}
int pnnest_retained_install(struct pnnest_retained *target,uint32_t bytes,
    const struct pnnest_handoff *source,uint32_t context_bytes,uint32_t signature,uint32_t epoch) {
    uintptr_t a=(uintptr_t)target,b=(uintptr_t)source;
    if(!target||(a&3u)||bytes!=sizeof(*target)||epoch!=PNNEST_RETAINED_EPOCH||
       !source||(a<b?b-a<sizeof(*target):a-b<sizeof(*source))||
       !pnnest_handoff_valid(source,context_bytes,signature)||source->reserved!=1)return -6101;
    uint8_t *p=(uint8_t *)target;const uint8_t *q=(const uint8_t *)source;
    for(uint32_t i=0;i<sizeof(*target);i++)if(p[i])return -6101;
    target->magic=PNNEST_RETAINED_MAGIC;target->version=1;target->bytes=sizeof(*target);
    target->epoch=epoch;target->source_crc=source->crc32;
    p=(uint8_t *)&target->handoff;
    for(uint32_t i=0;i<sizeof(*source);i++)p[i]=q[i];
    target->crc32=crc(target);target->commit=PNNEST_RETAINED_MAGIC^target->crc32;
    return 0;
}

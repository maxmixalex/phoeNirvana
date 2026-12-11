/* PL08x-style two-channel software contract, inferred for this CM profile.
 * No PID/PrimeCell identity is supplied. Only polling memory-to-memory mode
 * is supported; IRQ routing, peripheral requests, LLIs, endian conversion,
 * arbitration and timing are deliberately unimplemented and fail explicitly.
 * EnabledChannels is derived from retained channel enable state, including
 * halted/gated channels. It is never forced idle for an Off caller.
 */
#include "cm_power.h"
static struct pn_cm_dma_state pn_cm_dma;
const struct pn_cm_dma_state *pn_cm_dma_observe(void) { return &pn_cm_dma; }
uint32_t pn_cm_dma_enabled(void) {
    return (pn_cm_dma.channel[0].configuration&1u) |
           ((pn_cm_dma.channel[1].configuration&1u)<<1);
}
void pn_cm_dma_reset(void) {
    memset(&pn_cm_dma,0,sizeof pn_cm_dma);
    pn_cm_dma.known=1; /* Actual model-reset event, not a legacy-SNP assumption. */
}
static int pn_cm_dma_fail(const char *why,uint32_t a,uint32_t v,int write) {
    pn_cm_power_fault(why,a,v,write);return 0;
}
static int pn_cm_dma_guard(uint32_t a,uint32_t v,int write) {
    if ((product&~15u)!=0x110u || emulate_cx2 || !pn_cm_dma.known)
        return pn_cm_dma_fail("unknown-or-non-CM-DMA-state",a,v,write);
    if ((a&3u) || a<0xbc000000u || a>=0xbc000200u)
        return pn_cm_dma_fail("unsupported-DMA-address-or-width",a,v,write);
    /* Inferred read-only status island. A closed engine clock retains state;
     * it cannot make a programmed/enabled channel disappear from this word. */
    if ((pmu.disable&0x08000000u) && (write || a!=0xbc00001cu))
        return pn_cm_dma_fail("DMA-engine-gated",a,v,write);
    return 1;
}
static int pn_cm_dma_span(uint32_t a,uint32_t bytes) {
    if (!bytes || a>UINT32_MAX-(bytes-1u)) return 0;
    return (a>=0x10000000u && a-0x10000000u<=0x02000000u-bytes) ||
           (a>=0xa4000000u && bytes<=0x20000u && a-0xa4000000u<=0x20000u-bytes);
}
static int pn_cm_dma_transfer(unsigned index) {
    struct pn_cm_dma_channel *c=&pn_cm_dma.channel[index];
    if (!(pn_cm_dma.configuration&1u) || !(c->configuration&1u) ||
        (c->configuration&(1u<<18))) return 1;
    if (pmu.disable&0x08000000u)
        return pn_cm_dma_fail("DMA-start-with-engine-gated",0xbc000110u+32u*index,c->configuration,1);
    uint32_t sw=(c->control>>18)&7u,dw=(c->control>>21)&7u;
    if ((c->configuration&0x1fffeu) || c->lli || sw>2u || sw!=dw ||
        (c->control&0x30000000u))
        return pn_cm_dma_fail("unsupported-DMA-flow-IRQ-LLI-width",0xbc000110u+32u*index,c->configuration,1);
    uint32_t n=c->control&4095u,width=1u<<sw;
    if (!n) return pn_cm_dma_fail("zero-length-DMA-transfer",0xbc00010cu+32u*index,c->control,1);
    uint32_t source_bytes=(c->control&(1u<<26))?n*width:width;
    uint32_t destination_bytes=(c->control&(1u<<27))?n*width:width;
    if ((c->source&(width-1u)) || (c->destination&(width-1u)) ||
        !pn_cm_dma_span(c->source,source_bytes) || !pn_cm_dma_span(c->destination,destination_bytes))
        return pn_cm_dma_fail("DMA-memory-range-or-alignment",0xbc000100u+32u*index,c->source,1);
    uint8_t *source=phys_mem_ptr(c->source,source_bytes);
    uint8_t *destination=phys_mem_ptr(c->destination,destination_bytes);
    if (!source || !destination)
        return pn_cm_dma_fail("DMA-memory-not-backed",0xbc000100u+32u*index,c->source,1);
    /* Atomic functional bus beat sequence, with explicit increment/fixed
     * endpoints. Physical latency/cache coherency are not qualified here. */
    for (uint32_t i=0;i<n;i++) {
        uint8_t beat[4];memcpy(beat,source,width);memcpy(destination,beat,width);
        if (c->control&(1u<<26)) source+=width;
        if (c->control&(1u<<27)) destination+=width;
    }
    if (c->control&(1u<<26)) c->source+=n*width;
    if (c->control&(1u<<27)) c->destination+=n*width;
    if (c->control&(1u<<31)) pn_cm_dma.raw_terminal|=1u<<index;
    c->control&=~4095u;c->configuration&=~1u;
    ++pn_cm_dma.transfers;pn_cm_dma.bytes+=n*width;
    return 1;
}
uint32_t pn_cm_dma_read(uint32_t a) {
    if (!pn_cm_dma_guard(a,0,0)) return 0;
    uint32_t off=a-0xbc000000u;
    switch(off) {
    case 0x00:case 0x04:case 0x0c:return 0; /* IRQ enables are unsupported. */
    case 0x14:return pn_cm_dma.raw_terminal;
    case 0x18:return pn_cm_dma.raw_error;
    case 0x1c:return pn_cm_dma_enabled();
    case 0x30:return pn_cm_dma.configuration;
    }
    if (off>=0x100u && off<0x140u && (off&31u)<=16u) {
        const struct pn_cm_dma_channel *c=&pn_cm_dma.channel[(off-0x100u)>>5];
        switch(off&31u) {
        case 0:return c->source;case 4:return c->destination;case 8:return c->lli;
        case 12:return c->control;case 16:return c->configuration;
        }
    }
    pn_cm_dma_fail("unimplemented-DMA-register",a,0,0);return 0;
}
void pn_cm_dma_write(uint32_t a,uint32_t value) {
    if (!pn_cm_dma_guard(a,value,1)) return;
    uint32_t off=a-0xbc000000u;
    if(off==0x08u) {pn_cm_dma.raw_terminal&=~(value&3u);return;}
    if(off==0x10u) {pn_cm_dma.raw_error&=~(value&3u);return;}
    if(off==0x30u) {
        if(value&~1u) {pn_cm_dma_fail("unsupported-DMA-global-config",a,value,1);return;}
        pn_cm_dma.configuration=value;
        if(pn_cm_dma_transfer(0))pn_cm_dma_transfer(1);
        return;
    }
    if(off>=0x100u && off<0x140u && (off&31u)<=16u) {
        unsigned i=(off-0x100u)>>5;struct pn_cm_dma_channel *c=&pn_cm_dma.channel[i];
        if((c->configuration&1u) && !(c->configuration&(1u<<18)) && (off&31u)!=16u) {
            pn_cm_dma_fail("write-to-running-DMA-channel",a,value,1);return;
        }
        switch(off&31u) {
        case 0:c->source=value;return;
        case 4:c->destination=value;return;
        case 8:
            if(value) {pn_cm_dma_fail("unsupported-DMA-linked-list",a,value,1);return;}
            c->lli=value;return;
        case 12:c->control=value;return;
        case 16:
            if(value&~((1u<<18)|1u)) {pn_cm_dma_fail("unsupported-DMA-flow-or-IRQ-config",a,value,1);return;}
            c->configuration=value;pn_cm_dma_transfer(i);return;
        }
    }
    pn_cm_dma_fail("unimplemented-DMA-register",a,value,1);
}
bool pn_cm_dma_suspend(emu_snapshot *s) {
    const uint32_t header[4]={0x414d4443u,1u,sizeof pn_cm_dma,0u};
    return pn_cm_dma.known==1u && snapshot_write(s,header,sizeof header) &&
           snapshot_write(s,&pn_cm_dma,sizeof pn_cm_dma);
}
bool pn_cm_dma_resume(const emu_snapshot *s) {
    uint32_t header[4];struct pn_cm_dma_state next;
    if(!snapshot_read(s,header,sizeof header) || header[0]!=0x414d4443u ||
       header[1]!=1u || header[2]!=sizeof next || header[3] ||
       !snapshot_read(s,&next,sizeof next) || next.known!=1u ||
       next.configuration&~1u || (next.raw_terminal|next.raw_error)&~3u) return false;
    for(unsigned i=0;i<2;i++)if(next.channel[i].lli ||
        next.channel[i].configuration&~((1u<<18)|1u))return false;
    pn_cm_dma=next;return true;
}

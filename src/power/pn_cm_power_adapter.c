/* SPDX-License-Identifier: MIT */
#include "pn_cm_power_adapter.h"
#define MAGIC 0x314d4350u
#define PMU 0x900b0000u
#define GPIO 0x90000154u
#define VIC 0xdc000000u
#define crc pn_platform_identity_crc32
static int identity(const struct pn_cm_power_state *s){
    return s&&s->magic==MAGIC&&pn_platform_identity_valid(&s->identity)&&
        pn_power_product(s->identity.product)&&s->identity.ram_profile_bytes==0x02000000u&&
        s->identity_crc==crc(&s->identity,sizeof s->identity);
}
static uint32_t saved_crc(const struct pn_cm_power_state *s){
    uint32_t x[]={s->generation,s->identity_crc,s->wake_mask,s->gate18,s->gate20,s->gpio154,s->clock,
        s->vic_enable,s->vic_routing_crc};
    return crc(x,sizeof x);
}
int pn_cm_adapter_capture(struct pn_cm_power_state *s,const struct pn_platform_identity *p,
        uint32_t t0,uint32_t t1){
    if(!s||!p||s->magic||s->phase)return 0;
    uintptr_t a=(uintptr_t)s,b=(uintptr_t)p;
    if(a>UINTPTR_MAX-sizeof *s||b>UINTPTR_MAX-sizeof *p||
       !(a+sizeof *s<=b||b+sizeof *p<=a))return 0;
    if(!pn_platform_identity_valid(p)||p->build_tag0!=t0||p->build_tag1!=t1||
       !pn_power_product(p->product)||p->ram_profile_bytes!=0x02000000u)return 0;
    unsigned char *d=(unsigned char *)s;for(unsigned i=0;i<sizeof *s;i++)d[i]=0;
    s->identity=*p;s->identity_crc=crc(&s->identity,sizeof s->identity);
    s->phase=PN_CM_ADAPTER_READY;s->magic=MAGIC;return 1;
}
static int get(const struct pn_cm_power_bus *b,uint32_t a,uint32_t *v){return b->read32(b->context,a,v);}
static int put(const struct pn_cm_power_bus *b,uint32_t a,uint32_t v){
    uint32_t r;return b->write32(b->context,a,v)&&get(b,a,&r)&&r==v;
}
static int bus(const struct pn_cm_power_bus *b){return b&&b->read32&&b->write32;}
static int error(struct pn_cm_power_state *s,int e){if(s)s->last_error=e;return e;}
static int saved_valid(const struct pn_cm_power_state *s){
    if(!identity(s))return PN_CM_ADAPTER_IDENTITY;
    return s->saved_crc==saved_crc(s)?0:PN_CM_ADAPTER_STATE;
}
static int safe_rejection(int e){
    return (e<=PN_CM_POWER_GUARD&&e>=PN_CM_POWER_PUBLISH)||
        e==PN_CM_ADAPTER_BUS||e==PN_CM_ADAPTER_VERIFY;
}
static int cancelled(const struct pn_cm_power_state *s,uint32_t phase){
    return s->phase==phase&&s->generation==s->completed&&
        (safe_rejection(s->last_error)||s->last_error==PN_CM_ADAPTER_NATIVE_REJECT);
}
int pn_cm_adapter_cancel(struct pn_cm_power_state *s,int rejected){
    if(!identity(s)||s->phase!=PN_CM_ADAPTER_READY||s->borrowed.state||
       s->generation!=s->completed)return 0;
    if(rejected==PN_CM_ADAPTER_NATIVE_REJECT){
        if(s->last_error&&!safe_rejection(s->last_error)&&s->last_error!=rejected)return 0;
        s->last_error=rejected;
    }else if(rejected!=s->last_error||!safe_rejection(rejected))return 0;
    s->saved_crc=saved_crc(s);s->phase=PN_CM_ADAPTER_CANCEL_PENDING;return 1;
}
static int routing_crc(const struct pn_cm_power_bus *b,uint32_t *value){
    uint32_t words[34];
    if(!get(b,VIC+0x0c,&words[0])||!get(b,VIC+0x34,&words[1]))return 0;
    for(unsigned i=0;i<16;i++)
        if(!get(b,VIC+0x100+4*i,&words[2+i])||!get(b,VIC+0x200+4*i,&words[18+i]))return 0;
    *value=crc(words,sizeof words);return 1;
}
int pn_cm_adapter_restore(struct pn_cm_power_state *s,const struct pn_cm_power_bus *b){
    uint32_t load,effective;
    int valid=saved_valid(s);if(valid)return error(s,valid);
    if(!bus(b)||s->phase!=PN_CM_ADAPTER_ARMED)
        return error(s,PN_CM_ADAPTER_STATE);
    if(!get(b,PMU,&load)||!get(b,PMU+0x24,&effective)||load!=s->clock||effective!=s->clock)
        return error(s,PN_CM_ADAPTER_VERIFY);
    /* GPIO was temporarily changed by the exact CM SRAM leaf. Gates may have
     * been changed by Boot1. Preserve the native quiesced values for its own
     * subsequent unwind; the adapter does not reopen arbitrary peripherals. */
    if(!put(b,PMU+0x18,s->gate18)||!put(b,PMU+0x20,s->gate20)||
       !put(b,GPIO,s->gpio154)||!put(b,PMU+4,s->wake_mask))return error(s,PN_CM_ADAPTER_BUS);
    /* Boot1 has disabled the VIC, but CPU I/F may already be unmasked here.
     * Do not enable a source on Boot1's stack before native context restore. */
    s->borrowed.state=0;s->phase=PN_CM_ADAPTER_RESTORING;
    s->last_error=0;return 0;
}
#if defined(__arm__)
__attribute__((target("thumb")))
#endif
int pn_cm_adapter_resume_irqs(struct pn_cm_power_state *s,const struct pn_cm_power_bus *b){
    uint32_t enabled,routing;
    int valid=saved_valid(s);if(valid)return error(s,valid);
    if(!bus(b)||s->borrowed.state)
        return error(s,PN_CM_ADAPTER_STATE);
    if(cancelled(s,PN_CM_ADAPTER_CANCEL_PENDING)){
        s->phase=PN_CM_ADAPTER_CANCEL_UNWOUND;return 0; /* No VIC or completion write. */
    }
    if(s->phase!=PN_CM_ADAPTER_QUERY_CHECKED)return error(s,PN_CM_ADAPTER_STATE);
    if(!get(b,VIC+0x10,&enabled)||!routing_crc(b,&routing))return error(s,PN_CM_ADAPTER_BUS);
    /* Exact observed CM Boot1 handoff: all enables cleared, routing retained.
     * Unknown firmware/routing must not inherit this restoration contract. */
    if(enabled||routing!=s->vic_routing_crc)return error(s,PN_CM_ADAPTER_VERIFY);
    if(!put(b,VIC+0x10,s->vic_enable))return error(s,PN_CM_ADAPTER_BUS);
    s->completed++;s->phase=PN_CM_ADAPTER_QUERY_PENDING;s->last_error=0;return 0;
}
int pn_cm_adapter_wake_query(struct pn_cm_power_state *s,uint32_t reason,uint32_t phase){
    int valid=saved_valid(s);if(valid)return error(s,valid);
    if(s->borrowed.state)return error(s,PN_CM_ADAPTER_STATE);
    if(phase==PN_CM_ADAPTER_QUERY_PENDING&&cancelled(s,PN_CM_ADAPTER_CANCEL_UNWOUND)){
        s->phase=PN_CM_ADAPTER_READY;return 1; /* Internal software cancellation, not wake enum. */
    }
    if((phase!=PN_CM_ADAPTER_RESTORING&&phase!=PN_CM_ADAPTER_QUERY_PENDING)||
       s->phase!=phase||!s->generation||s->last_error||
       s->generation-s->completed!=(phase==PN_CM_ADAPTER_RESTORING))
        return error(s,PN_CM_ADAPTER_STATE);
    if(reason!=PN_CM_ADAPTER_WAKE_ON)return error(s,PN_CM_ADAPTER_VERIFY);
    s->phase=phase==PN_CM_ADAPTER_RESTORING?PN_CM_ADAPTER_QUERY_CHECKED:PN_CM_ADAPTER_READY;
    return 0; /* Original enum: wakeupOnKey, derived from the real ON record. */
}
#if defined(__arm__)
__attribute__((target("thumb")))
#endif
int pn_cm_adapter_prepare(struct pn_cm_power_state *s,const struct pn_cm_power_memory *m,
        const struct pn_cm_power_bus *b,const struct pn_cm_power_preconditions *p){
    uint32_t effective,reason;
    if(!identity(s))return error(s,PN_CM_ADAPTER_IDENTITY);
    if(!p||!bus(b)||s->phase!=PN_CM_ADAPTER_READY||
       p->product!=s->identity.product||p->ram_bytes!=s->identity.ram_profile_bytes||
       p->asic!=(s->identity.raw_asic&0x00ffffffu)||s->generation==~0u||
       s->generation!=s->completed||s->borrowed.state)
        return error(s,PN_CM_ADAPTER_STATE);
    static const uint32_t addresses[]={PMU+4,PMU+0x18,PMU+0x20,GPIO,PMU,PMU+0x24,PMU+8};
    uint32_t *values[]={&s->wake_mask,&s->gate18,&s->gate20,&s->gpio154,&s->clock,&effective,&reason};
    for(unsigned i=0;i<7;i++)if(!get(b,addresses[i],values[i]))return error(s,PN_CM_ADAPTER_BUS);
    /* Only ON deep wake is modeled/qualified. Do not silently replace a
     * different configured wake contract, or acknowledge an unknown reason. */
    if(!s->clock||s->clock!=effective||(s->wake_mask&~PN_CM_ADAPTER_WAKE_ON)||
       (reason&~PN_CM_ADAPTER_WAKE_ON)||s->gpio154>255u)
        return error(s,PN_CM_ADAPTER_VERIFY);
    if(!get(b,VIC+0x10,&s->vic_enable)||!routing_crc(b,&s->vic_routing_crc))
        return error(s,PN_CM_ADAPTER_BUS);
    if(!s->vic_enable)return error(s,PN_CM_ADAPTER_VERIFY);
    int rc=pn_cm_power_borrow(m,p,&s->borrowed);
    if(rc)return error(s,rc);
    if(!put(b,PMU+4,s->wake_mask|PN_CM_ADAPTER_WAKE_ON)){
        /* The caller must not run the leaf after an incomplete configuration.
         * Revert the borrowed code and the exact previous wake mask. */
        int restore=put(b,PMU+4,s->wake_mask);
        int release=pn_cm_power_release(m,&s->borrowed);
        return error(s,(!restore||release)?PN_CM_POWER_ROLLBACK:PN_CM_ADAPTER_BUS);
    }
    /* W1C the previous accepted wake reason only after all guards and code
     * publication succeeded. This does not touch any VIC pending IRQ. */
    if(reason&&(!b->write32(b->context,PMU+8,reason)||!get(b,PMU+8,&effective)||effective)){
        int restore=put(b,PMU+4,s->wake_mask);
        int release=pn_cm_power_release(m,&s->borrowed);
        return error(s,(!restore||release)?PN_CM_POWER_ROLLBACK:PN_CM_ADAPTER_BUS);
    }
    /* Commit only after all bus writes/readbacks have succeeded. I/F remains
     * masked throughout this native transaction; the leaf is called only
     * after this success return. Rejected attempts do not consume a lifetime. */
    s->generation++;s->saved_crc=saved_crc(s);s->phase=PN_CM_ADAPTER_ARMED;
    s->last_error=0;return 0;
}

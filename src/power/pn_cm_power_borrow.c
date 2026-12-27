#include "pn_cm_power_borrow.h"
#include "pn_cm_power_leaf.inc"
static uint32_t crc32(const unsigned char *data,uint32_t bytes){
    uint32_t crc=~0u;for(uint32_t i=0;i<bytes;i++){
        crc^=(uint32_t)data[i]<<24;
        for(unsigned n=0;n<8;n++)crc=(crc<<1)^((crc&0x80000000u)?0x04c11db7u:0u);
    }return ~crc;
}
static int span(uint32_t a,uint32_t n,uint32_t lo,uint32_t hi){return n&&a>=lo&&a<=hi&&n<=hi-a;}
static int read32(const struct pn_cm_power_memory *m,uint32_t a,uint32_t *v){
    unsigned char b[4];if(!m->read(m->context,a,b,4))return 0;
    *v=(uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24;return 1;
}
static int copy(const struct pn_cm_power_memory *m,uint32_t dst,uint32_t src,uint32_t n){
    unsigned char b[32];for(uint32_t i=0;i<n;){uint32_t k=n-i;if(k>sizeof b)k=sizeof b;
        if(!m->read(m->context,src+i,b,k)||!m->write(m->context,dst+i,b,k))return 0;
        i+=k;
    }return 1;
}
static int equal(const struct pn_cm_power_memory *m,uint32_t a,uint32_t b,uint32_t n){
    unsigned char x[32],y[32];for(uint32_t i=0;i<n;){uint32_t k=n-i;if(k>sizeof x)k=sizeof x;
        if(!m->read(m->context,a+i,x,k)||!m->read(m->context,b+i,y,k))return -1;
        for(uint32_t j=0;j<k;j++)if(x[j]!=y[j])return 0;
        i+=k;
    }return 1;
}
static int restore_window(const struct pn_cm_power_memory *m,uint32_t backup){
    return copy(m,PN_CM_POWER_WINDOW,backup,PN_CM_POWER_WINDOW_BYTES)&&
        equal(m,PN_CM_POWER_WINDOW,backup,PN_CM_POWER_WINDOW_BYTES)==1&&
        m->publish_code(m->context,PN_CM_POWER_WINDOW,PN_CM_POWER_WINDOW_BYTES);
}
int pn_cm_power_release(const struct pn_cm_power_memory *m,struct pn_cm_power_borrowed *s){
    if(!m||!m->read||!m->write||!m->publish_code||!s||s->state!=1u||
       s->entry!=PN_CM_POWER_ENTRY||s->bytes!=sizeof pn_cm_power_leaf||
       (s->backup&3u)||!span(s->backup,PN_CM_POWER_WINDOW_BYTES,0x10000000u,0x12000000u))
        return PN_CM_POWER_GUARD;
    if(!restore_window(m,s->backup))return PN_CM_POWER_ROLLBACK;
    s->state=0;return 0;
}
/* ARM926 interworking is limited to this internal C function. Public power
 * entries, native MMIO callbacks, finalizer and SRAM leaf remain ARM. */
#if defined(__arm__)
__attribute__((target("thumb")))
#endif
int pn_cm_power_borrow(const struct pn_cm_power_memory *m,
        const struct pn_cm_power_preconditions *p,struct pn_cm_power_borrowed *out){
    static const uint32_t starts[5]={0xa4004000u,0xa4000000u,0xa4001000u,0xa40019f4u,0xa4012eb0u};
    static const uint32_t sizes[5]={0x4000u,0x100u,0x9f4u,0x101cu,0x200u};
    uint32_t backups[5],count;
    unsigned char header[256];
    if(!m||!m->read||!m->write||!m->publish_code||!p||!out)return PN_CM_POWER_GUARD;
    out->state=out->backup=out->entry=out->bytes=0;
    if(p->asic!=0x101u||!pn_power_product(p->product)||p->ram_bytes!=0x02000000u||
       (p->cpsr&0xc0u)!=0xc0u||p->ttbr!=0xa4004000u||
       p->dma_enabled||(p->lcd_control&1u))return PN_CM_POWER_GUARD;
    if(!read32(m,PN_CM_SAVE_GLOBAL+0xacu,&count))return PN_CM_POWER_READ;
    if(count!=5u)return PN_CM_POWER_GUARD;
    for(uint32_t i=0;i<5;i++){
        uint32_t a=PN_CM_SAVE_GLOBAL+0xb0u+12u*i,src,n;
        if(!read32(m,a,&src)||!read32(m,a+4,&backups[i])||!read32(m,a+8,&n))return PN_CM_POWER_READ;
        if(src!=starts[i]||n!=sizes[i]||(backups[i]&3u)||!span(backups[i],n,0x10000000u,0x12000000u))return PN_CM_POWER_GUARD;
        for(uint32_t j=0;j<i;j++)if(backups[i]<backups[j]+sizes[j]&&backups[j]<backups[i]+n)return PN_CM_POWER_GUARD;
    }
    /* Native saved-L1 copy plus exact live TTBR header fields anchor the save.
     * Every byte of the borrowed interval must still match its native backup. */
    /* Preserve the exact seven 32-bit reads and their fail-fast order. */
    static const uint32_t header_addresses[7]={0x90030000u,0x90030004u,0x900b0000u,
        0x90030008u,0x9003000cu,0x90030010u,0x90030014u};
    uint32_t words[7];
    for(unsigned i=0;i<7;i++)if(!read32(m,header_addresses[i],&words[i]))return PN_CM_POWER_READ;
    if(words[0]!=0xb1a7e3b1u||words[1]!=1u||words[3]!=0x101072e4u||words[4]!=p->ttbr||
       !words[6]||words[6]!=words[2])return PN_CM_POWER_GUARD;
    if(!m->read(m->context,0x90030000u,header,sizeof header))return PN_CM_POWER_READ;
    uint32_t wanted=(uint32_t)header[40]|(uint32_t)header[41]<<8|
        (uint32_t)header[42]<<16|(uint32_t)header[43]<<24;
    header[40]=header[41]=header[42]=header[43]=0;
    if(crc32(header,sizeof header)!=wanted)return PN_CM_POWER_GUARD;
    int published=equal(m,0x90030000u,PN_CM_SAVE_GLOBAL+0x10u,256u);
    if(published<0)return PN_CM_POWER_READ;
    if(!published)return PN_CM_POWER_GUARD;
    uint32_t live_pte,saved_pte;
    if(!read32(m,p->ttbr,&live_pte)||!read32(m,backups[0],&saved_pte))return PN_CM_POWER_READ;
    if(words[5]!=live_pte||words[5]!=saved_pte)return PN_CM_POWER_GUARD;
    int same=equal(m,PN_CM_POWER_WINDOW,backups[2],PN_CM_POWER_WINDOW_BYTES);
    if(same<0)return PN_CM_POWER_READ;
    if(!same)return PN_CM_POWER_GUARD;
    int failure=PN_CM_POWER_OK;
    for(uint32_t i=0;i<sizeof pn_cm_power_leaf;i+=4u)
        if(!m->write(m->context,PN_CM_POWER_WINDOW+i,pn_cm_power_leaf+i,4u)){failure=PN_CM_POWER_WRITE;break;}
    if(!failure){
        unsigned char readback[4];
        for(uint32_t i=0;i<sizeof pn_cm_power_leaf;i+=4u){
            if(!m->read(m->context,PN_CM_POWER_WINDOW+i,readback,4u)){failure=PN_CM_POWER_READ;break;}
            for(uint32_t j=0;j<4u;j++)if(readback[j]!=pn_cm_power_leaf[i+j])failure=PN_CM_POWER_WRITE;
            if(failure)break;
        }
    }
    if(!failure&&!m->publish_code(m->context,PN_CM_POWER_WINDOW,sizeof pn_cm_power_leaf))failure=PN_CM_POWER_PUBLISH;
    if(failure){
        if(!restore_window(m,backups[2]))return PN_CM_POWER_ROLLBACK;
        return failure;
    }
    out->state=1;out->backup=backups[2];out->entry=PN_CM_POWER_ENTRY;out->bytes=sizeof pn_cm_power_leaf;
    return PN_CM_POWER_OK;
}

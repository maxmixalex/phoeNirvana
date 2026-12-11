/* SPDX-License-Identifier: MIT
 * ARM926 mappings used only while borrowing the original display. Large
 * pages are part of the stock framebuffer/stack layout; the destructive
 * handoff's separate identity_span contract remains unchanged.
 */
#ifndef PNLA_MEMORY_WORD
#define PNLA_MEMORY_WORD(address) (*(const volatile uint32_t *)(uintptr_t)(address))
#endif
struct anm_map { uint32_t ram,ttbr,domains,mmu; };
static int anm_init(const struct anm_map *m) {
    if (!m->mmu) return 1;
    if (!table_memory(m->ttbr,16384u,m->ram)) return 0;
    uint32_t own=PNLA_MEMORY_WORD(m->ttbr+4u*(m->ttbr>>20));
    return (own&3u)==2u && (own&0xfff00000u)==(m->ttbr&0xfff00000u);
}
/* Return a segment with one mapping and one AP field. A large-page segment
 * stops at the next coarse-table entry even though its AP covers 16 KiB. */
static int anm_mapping(const struct anm_map *m,uint32_t va,
                       uint32_t *physical,uint32_t *span) {
    if (!m->mmu) {
        if (!pn_range(va,1u,PN_RAM_BASE,m->ram)) return 0;
        *physical=va;*span=PN_RAM_BASE+m->ram-va;return 1;
    }
    uint32_t d=PNLA_MEMORY_WORD(m->ttbr+4u*(va>>20)),ap,pa,n;
    uint32_t domain=(m->domains>>(2u*((d>>5)&15u)))&3u;
    if (domain!=1u && domain!=3u) return 0;
    if ((d&3u)==2u) {
        pa=(d&0xfff00000u)|(va&0xfffffu);n=0x100000u-(va&0xfffffu);
        ap=(d>>10)&3u;
    } else if ((d&3u)==1u) {
        uint32_t l2=d&0xfffffc00u;
        if (!table_memory(l2,1024u,m->ram)) return 0;
        uint32_t own=PNLA_MEMORY_WORD(m->ttbr+4u*(l2>>20));
        if ((own&3u)!=2u || (own&0xfff00000u)!=(l2&0xfff00000u)) return 0;
        uint32_t p=PNLA_MEMORY_WORD(l2+4u*((va>>12)&255u));
        if ((p&3u)==1u) {
            pa=(p&0xffff0000u)|(va&0xffffu);n=4096u-(va&4095u);
            ap=(p>>(4u+2u*((va>>14)&3u)))&3u;
        } else if ((p&3u)==2u) {
            pa=(p&0xfffff000u)|(va&4095u);n=1024u-(va&1023u);
            ap=(p>>(4u+2u*((va>>10)&3u)))&3u;
        } else return 0; /* Fault/tiny pages are not this borrowed-frame contract. */
    } else return 0; /* Fine tables remain unsupported. */
    if ((domain==1u && !ap) || !pn_range(pa,n,PN_RAM_BASE,m->ram)) return 0;
    *physical=pa;*span=n;return 1;
}
static int anm_identity(const struct anm_map *m,uint32_t address,uint32_t bytes) {
    if (!bytes || address>0xffffffffu-(bytes-1u)) return 0;
    while (bytes) {
        uint32_t pa,n;
        if (!anm_mapping(m,address,&pa,&n) || pa!=address) return 0;
        if (n>bytes) n=bytes;
        address+=n;bytes-=n;
    }
    return 1;
}
static int anm_away(const struct anm_map *m,uint32_t address,uint32_t bytes,
                    uint32_t frame,uint32_t backup,uint32_t write_bytes) {
    if (!bytes || address>0xffffffffu-(bytes-1u)) return 0;
    while (bytes) {
        uint32_t pa,n;
        if (!anm_mapping(m,address,&pa,&n)) return 0;
        if (n>bytes) n=bytes;
        if (overlaps(frame,write_bytes,pa,n) || overlaps(backup,write_bytes,pa,n)) return 0;
        address+=n;bytes-=n;
    }
    return 1;
}
static int anm_tables_away(const struct anm_map *m,uint32_t frame,uint32_t backup,
                          uint32_t bytes) {
    if (!m->mmu) return 1;
    if (overlaps(frame,bytes,m->ttbr,16384u) ||
        overlaps(backup,bytes,m->ttbr,16384u)) return 0;
    for (uint32_t i=0;i<4096u;i++) {
        uint32_t d=PNLA_MEMORY_WORD(m->ttbr+4u*i),kind=d&3u,table,n;
        if (kind==1u) {table=d&0xfffffc00u;n=1024u;}
        else if (kind==3u) {table=d&0xfffff000u;n=4096u;}
        else continue;
        if (overlaps(frame,bytes,table,n) || overlaps(backup,bytes,table,n)) return 0;
    }
    return 1;
}

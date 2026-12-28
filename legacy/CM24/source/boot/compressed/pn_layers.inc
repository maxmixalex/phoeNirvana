/* SPDX-License-Identifier: MIT
 * The four streams share this decoder and its fixed probability workspace.
 * The OS, guest extension, resident and guest suffix are disjoint. Glyph
 * records follow the first stream and the last stream owns guest fixups. */
int pncp_decode(const void *source, uint32_t bytes, void *destination, uint32_t capacity) {
    const Byte *header = source;
    Byte *out = destination;
    uint32_t at = (uintptr_t)source;
    if (at < PNCP_INPUT_BASE || at >= PNCP_INPUT_END || bytes > PNCP_INPUT_END-at ||
        bytes < 128u || (uintptr_t)out != PNCP_OUTPUT_BASE)
        return PNCP_ARGUMENT;
    Byte hash[32];
#ifdef PN_PAIRED_DECODE
#ifdef PN_IMAGE_COUNT
    /* The launcher already matched all header bytes. Store only fingerprints
     * for the post-relocation check so more guests fit in the same SRAM. */
    digest(header,128,hash);
    unsigned i = 0;
    while (i < PN_IMAGE_COUNT && !equal(hash,pn_image_hashes[i],32)) ++i;
    if (i == PN_IMAGE_COUNT) return PNCP_HEADER;
#else
    if (!equal(header,pn_expected_header,128)) return PNCP_HEADER;
#endif
#endif
    uint32_t left = bytes-128u, total = rd32(header+16), done = 0;
    if (rd32(header+8)!=4 || rd32(header+12)!=left || !total || total>capacity)
        return PNCP_BOUNDS;
    const Byte *src = header+128;
    STAGE(PN_STAGE_PACKED_SHA,left,0);
    PROGRESS(PN_STAGE_PACKED_SHA,0,left);
    digest(src,left,hash);
    if (!equal(hash,header+72,32)) return PNCP_INPUT_HASH;
    STAGE(PN_STAGE_LZMA,left,total);
    static const Byte props[5] = {0x5d,0,0,0x80,0};
    for (unsigned part=0; part<4; ++part) {
        /* The first shared code block follows the variable-size OS and
         * its zero-initialized gap. No staging allocation for these bytes. */
        if (part == 1) {
            uint32_t gap = rd32(header+24);
            if (gap > total-done) return PNCP_BOUNDS;
            memset(out+done, 0, gap);
            done += gap;
        }
        if (left<12) return PNCP_BOUNDS;
        uint32_t raw=rd32(src), packed=rd32(src+4), edits=rd32(src+8);
        src+=12; left-=12;
        if (!raw || raw>total-done || packed>left || edits>left-packed)
            return PNCP_BOUNDS;
        SizeT written=raw, used=packed;
        ELzmaStatus status=LZMA_STATUS_NOT_SPECIFIED;
        allocated=0;
#ifdef PN_DECODE_ANIMATION
        SRes rc=decode_chunks(out+done,&written,src,&used,props,&status);
#else
        SRes rc=LzmaDecode(out+done,&written,src,&used,props,5,LZMA_FINISH_END,&status,&allocator);
#endif
        if (rc!=SZ_OK || written!=raw || used!=packed || status!=LZMA_STATUS_FINISHED_WITH_MARK)
            return PNCP_DECODE;
        arm_unfilter(out+done,raw);
        done+=raw; left-=packed+edits; src+=packed;
        while (edits) {
            if (edits<8) return PNCP_BOUNDS;
            uint32_t offset=rd32(src), n=rd32(src+4);
            edits-=8; src+=8;
            if (offset>done || n>done-offset || n>edits) return PNCP_BOUNDS;
            memmove(out+offset,src,n);
            src+=n; edits-=n;
        }
#ifdef PN_CX64_LCD
        /* The packed CM glyph layout has a lossless inverse inside PNOS.
         * Restore it once in unused CX RAM, before applying guest fixups.
         * No extra data is linked into PNRT or copied into CM staging. */
        const uint32_t extra=rd32(header+124);
        if (!part && extra) {
            Byte *scratch=(Byte *)0x12000000u;
            if (extra>(8u<<20) || done>(32u<<20)) return PNCP_BOUNDS;
            written=extra; used=left; status=LZMA_STATUS_NOT_SPECIFIED;
            allocated=0;
            rc=decode_chunks(scratch,&written,src,&used,props,&status);
            if (rc!=SZ_OK || written!=extra || used>left ||
                status!=LZMA_STATUS_FINISHED_WITH_MARK) return PNCP_DECODE;
            src+=used; left-=used;
            arm_unfilter(scratch,extra);
            uint32_t at=0;
            while (at<extra) {
                if (extra-at<8) return PNCP_BOUNDS;
                uint32_t dst=rd32(scratch+at), n=rd32(scratch+at+4);
                at+=8;
                if (dst>done || n>done-dst || n>extra-at) return PNCP_BOUNDS;
                memmove(out+dst,scratch+at,n);
                at+=n;
            }
        }
#endif
    }
    if (left || done!=total) return PNCP_DECODE;
#if defined(PN_LAUNCH_CM31_SERVICE) && defined(PN_DECODE_ANIMATION) && defined(__arm__)
    __asm__ volatile("1: mrc p15,0,pc,c7,c14,3\n bne 1b\n"
                     "mcr p15,0,%0,c7,c10,4"::"r"(0u):"memory","cc");
#endif
    return PNCP_OK;
}

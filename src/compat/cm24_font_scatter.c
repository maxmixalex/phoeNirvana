/* SPDX-License-Identifier: MIT
 * Serialized component only: fixed scatter decode with original-address pools.
 * No scheduler/exception-safe cache protocol or product installer is provided.
 */
#include <stdint.h>
#include "cm24_font_bank.h"

struct bank_entry { uint32_t source, bytes, decoded; };
struct font_entry {
    uint32_t address, pixels, rows, height, stride, banks, bytes;
    struct bank_entry bank[2];
};
struct pool_entry { uint32_t address, bytes; };
#include "scatter-directory.inc"

uint32_t pnsf_controls[74][17];
uint32_t pnsf_stats[16];
uint8_t pnsf_rows_initialized[74],pnsf_first_row_bank[74];
extern int pnsf_original_setfont(uint32_t);
extern int pnsf_original_select(uint32_t, uint32_t);

static int index_of(uint32_t font) {
    for (unsigned i=0;i<74;++i) if (pnsf_fonts[i].address==font) return (int)i;
    return -1;
}
static void put(uint32_t a,uint32_t value) { *(uint32_t *)(uintptr_t)a=value; }
static uint32_t get(uint32_t a) { return *(const uint32_t *)(uintptr_t)a; }

static uint8_t *metric_at(uint32_t offset) {
    return (uint8_t *)(uintptr_t)(pnsf_metric_buffers[offset>=65536u]+(offset&65535u));
}

/* Same bounded independent LZ4 algorithm, with a two-piece fixed output. The
 * second piece has 61440 bytes; none of the built-in banks exceeds 125990. */
int pnsf_decode_metrics(const uint8_t *src,uint32_t sn,uint32_t dn) {
    uint32_t si=0,di=0,start=(uint32_t)(uintptr_t)src;
    if (!sn || !dn || dn>126976u || start>0xffffffffu-sn) return -1;
    for (uint32_t piece=0;piece<2;++piece) {
        uint32_t address=pnsf_metric_buffers[piece],bytes=piece?61440u:65536u;
        if (!(start+sn<=address || address+bytes<=start)) return -1;
    }
    while (si<sn) {
        uint32_t token=src[si++],count=token>>4;
        if (count==15u) {
            uint32_t more;
            do {
                if (si==sn) return -2;
                more=src[si++];if (count>dn || more>dn-count) return -2;
                count+=more;
            } while (more==255u);
        }
        if (count>sn-si || count>dn-di) return -2;
        while (count--) *metric_at(di++)=src[si++];
        if (si==sn) return di==dn?0:-2;
        if (sn-si<2u) return -2;
        uint32_t offset=(uint32_t)src[si]|(uint32_t)src[si+1u]<<8;si+=2u;
        if (!offset || offset>di) return -2;
        count=(token&15u)+4u;
        if (count==19u) {
            uint32_t more;
            do {
                if (si==sn) return -2;
                more=src[si++];if (count>dn || more>dn-count) return -2;
                count+=more;
            } while (more==255u);
        }
        if (count>dn-di) return -2;
        while (count--) { *metric_at(di)=*metric_at(di-offset);++di; }
    }
    return -2;
}

static int containing(uint32_t address) {
    unsigned lo=0,hi=74;
    while (lo<hi) {
        unsigned mid=lo+(hi-lo)/2u;
        if (pnsf_fonts[mid].address<=address) lo=mid+1u;
        else hi=mid;
    }
    if (!lo) return -1;
    const struct font_entry *f=&pnsf_fonts[lo-1u];
    return address-f->address<f->bytes?(int)lo-1:-1;
}

/* Original metric loads can index beyond their formal tables into bitmap data.
 * Preserve those original bytes for every address, rather than only observed
 * missing Unicode values. A separate bank protects the two active font banks.
 * Reconstruct the original pixel offset and row-pointer values when a metric
 * index reaches another font's mutable metadata, too. */
static uint8_t original_byte(uint32_t address) {
    int index=containing(address);
    if (index<0) return *(const uint8_t *)(uintptr_t)address;
    const struct font_entry *f=&pnsf_fonts[index];
    uint32_t offset=address-f->address;
    if (offset>=f->pixels) {
        uint32_t bitmap_offset=offset-f->pixels,bank=0;
        while (bitmap_offset>=f->bank[bank].decoded) {
            bitmap_offset-=f->bank[bank].decoded;++bank;
        }
        if (pnsf_stats[0]==f->address)
            return *(const uint8_t *)(uintptr_t)(pnsf_buffers[bank]+bitmap_offset);
        if (pnsf_stats[6]!=f->address || pnsf_stats[7]!=bank+1u) {
            const struct bank_entry *b=&f->bank[bank];
            pnsf_stats[6]=0;
            if (pnsf_decode_metrics((const uint8_t *)(uintptr_t)b->source,b->bytes,b->decoded)) {
                ++pnsf_stats[3]; return 0;
            }
            pnsf_stats[6]=f->address;pnsf_stats[7]=bank+1u;++pnsf_stats[8];
        }
        return *metric_at(bitmap_offset);
    }
    if (offset>=0x94u && offset<0x98u)
        return (uint8_t)(f->pixels>>((offset-0x94u)*8u));
    if (pnsf_rows_initialized[index] && offset>=f->rows &&
        offset-f->rows<f->height*f->banks*4u) {
        uint32_t relative=offset-f->rows,row=relative/4u;
        if (row<f->height) row+=pnsf_first_row_bank[index]*f->height;
        uint32_t pointer=f->address+f->pixels+row*f->stride;
        return (uint8_t)(pointer>>((relative&3u)*8u));
    }
    return *(const uint8_t *)(uintptr_t)address;
}

uint32_t pnsf_metric_read(uint32_t address,uint32_t bytes) {
    uint32_t result=0;
    if (!bytes || bytes>4u || address>0xffffffffu-(bytes-1u)) {
        ++pnsf_stats[3];return 0;
    }
    for (uint32_t i=0;i<bytes;++i) result|=(uint32_t)original_byte(address+i)<<(i*8u);
    return result;
}

uint32_t pnsf_metric_hash(uint32_t address,uint32_t bytes) {
    uint32_t hash=2166136261u;
    for (uint32_t i=0;i<bytes;++i) hash=(hash^original_byte(address+i))*16777619u;
    return hash;
}

void pnsf_metric_copy(uint32_t address,uint32_t bytes,uint8_t *output) {
    for (uint32_t i=0;i<bytes;++i) output[i]=original_byte(address+i);
}

int pnsf_materialize(uint32_t font) {
    int index=index_of(font);
    if (index<0) return 0; /* Chinese and custom/default fonts retain original bytes. */
    if (pnsf_stats[0]==font) { ++pnsf_stats[2]; return 0; }
    const struct font_entry *f=&pnsf_fonts[index];
    pnsf_stats[0]=0; /* No partially decoded image is published as valid. */
    for (unsigned bank=0;bank<f->banks;++bank) {
        const struct bank_entry *b=&f->bank[bank];
        int status=pnfb_decode_lz4((const uint8_t *)(uintptr_t)b->source,b->bytes,
            (uint8_t *)(uintptr_t)pnsf_buffers[bank],b->decoded);
        if (status) { ++pnsf_stats[3]; return status; }
    }
    put(font+0x94u,pnsf_buffers[0]-font);
    pnsf_stats[0]=font; ++pnsf_stats[1];
    return 0;
}

/* Native SetFont reinitializes first-bank rows. Rebuild the complete table after
 * that original setup; native Unicode selector subsequently overrides its first
 * height entries for the selected bank. d4/d8/dc are left untouched here. */
static void rows(uint32_t font) {
    int index=index_of(font);
    if (index<0) return;
    const struct font_entry *f=&pnsf_fonts[index];
    pnsf_rows_initialized[index]=1;pnsf_first_row_bank[index]=0;
    for (unsigned bank=0;bank<f->banks;++bank)
        for (unsigned row=0;row<f->height;++row)
            put(font+f->rows+4u*(bank*f->height+row),pnsf_buffers[bank]+row*f->stride);
}

int pnsf_setfont(uint32_t font) {
    int status=pnsf_materialize(font);
    if (status) return status; /* Fixture catches errors; never draw invalid data. */
    status=pnsf_original_setfont(font);
    rows(get(0x1149321cu));
    return status;
}

int pnsf_select(uint32_t font,uint32_t bank) {
    int index=index_of(font);
    if (index<0) return pnsf_original_select(font,bank);
    const struct font_entry *f=&pnsf_fonts[index];
    if (bank>=f->banks) return -1;
    /* This check makes the serialized fixture's ownership precondition explicit.
     * It does not silently evict a borrowed font or use reclaimed original bytes. */
    if (pnsf_stats[0]!=font) { ++pnsf_stats[4]; return -1; }
    if (get(font+0xdcu)==bank) return 0;
    for (unsigned row=0;row<f->height;++row)
        put(font+f->rows+4u*row,pnsf_buffers[bank]+row*f->stride);
    pnsf_rows_initialized[index]=1;pnsf_first_row_bank[index]=(uint8_t)bank;
    put(font+0xdcu,bank);
    return 0;
}

int pnsf_register_pools(void) {
    if (pnsf_stats[5]) return -1;
    for (unsigned i=0;i<74;++i) {
        int status=((int (*)(void *,const char *,void *,uint32_t,uint32_t,uint32_t))0x103a92b8u)
            (pnsf_controls[i],pnsf_names[i],(void *)(uintptr_t)pnsf_pools[i].address,
             pnsf_pools[i].bytes,16u,6u);
        if (status) return status;
        ++pnsf_stats[5];
    }
    return 0;
}

uint32_t pnsf_hash(const uint8_t *data,uint32_t bytes) {
    uint32_t hash=2166136261u;
    for (uint32_t i=0;i<bytes;++i) hash=(hash^data[i])*16777619u;
    return hash;
}

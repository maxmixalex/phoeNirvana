/* Pure host fetch-range policy. No instruction/device memory access. */
#ifndef PN_PREFETCH_GUARD_H
#define PN_PREFETCH_GUARD_H
#include <stdint.h>
#include <stddef.h>
#ifndef NO_TRANSLATION
#error "The prefetch observer requires the reviewed interpreter-only build"
#endif

struct PnFetchRange { uint64_t first, limit; };
struct PnFetchPolicy { PnFetchRange ranges[8]; size_t count; };

static inline bool pn_fetch_number(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    unsigned base = 10;
    if (s[0]=='0' && s[1]=='x') { base=16; s+=2; if (!*s) return false; }
    uint64_t n=0;
    for (; *s; ++s) {
        unsigned d = *s>='0' && *s<='9' ? unsigned(*s-'0') :
            *s>='a' && *s<='f' ? unsigned(*s-'a'+10) :
            *s>='A' && *s<='F' ? unsigned(*s-'A'+10) : 99;
        if (d>=base || n>(UINT64_C(0x100000000)-d)/base) return false;
        n=n*base+d;
    }
    *out=n; return true;
}

static inline bool pn_fetch_add(PnFetchPolicy *p, const char *lo, const char *hi) {
    uint64_t first,limit;
    if (!pn_fetch_number(lo,&first) || !pn_fetch_number(hi,&limit) ||
        first>=limit || p->count==8 ||
        (p->count && first<p->ranges[p->count-1].limit)) return false;
    p->ranges[p->count++]={first,limit}; return true;
}

static inline bool pn_fetch_permitted(const PnFetchPolicy *p, uint32_t raw_pc,
                                      uint32_t width, uint32_t *fetch_address) {
    if (width!=2 && width!=4) return false;
    const uint32_t aligned=raw_pc & ~(width-1u);
    *fetch_address=aligned;
    if (!p->count) return true; /* default OFF */
    const uint64_t limit=uint64_t(aligned)+width;
    for (size_t i=0;i<p->count;++i)
        if (aligned>=p->ranges[i].first && limit<=p->ranges[i].limit) return true;
    return false;
}

extern "C" bool pn_before_fetch(uint32_t raw_pc, uint32_t width);
#endif

/* New CX-only model format. No legacy snapshot conversion or hardware claim. */
#ifndef PN_CX64_PROFILE_H
#define PN_CX64_PROFILE_H
#include <stdint.h>
#include <string.h>
#define PN_CX64_SNAPSHOT_VERSION 0x504e0206u
typedef struct { uint32_t words[8]; } pn_cx64_tag;
static inline int pn_cx64_tuple(uint32_t product, uint32_t features,
                               uint32_t ram, uint32_t user_flags) {
    return product == 0x100u && features == 5u && ram == 0x4000000u && user_flags == 0;
}
static inline pn_cx64_tag pn_cx64_identity(void) {
    const pn_cx64_tag tag = {{0x44495843u, 1u, 32u, 0x100u, 5u, 0x4000000u, 0u, 1u}};
    return tag;
}
static inline int pn_cx64_check_tag(uint32_t version, const pn_cx64_tag *tag) {
    const pn_cx64_tag expected = pn_cx64_identity();
    return version == PN_CX64_SNAPSHOT_VERSION && !memcmp(tag, &expected, sizeof expected);
}
static inline int pn_cx64_controller_pack(uint32_t out[4], int known, unsigned remaining) {
    if (!known || remaining > 3) return 0;
    out[0]=0x31434e50u; out[1]=1; out[2]=remaining; out[3]=0;
    return 1;
}
static inline int pn_cx64_controller_unpack(const uint32_t in[4], unsigned *remaining) {
    if (in[0]!=0x31434e50u || in[1]!=1 || in[2]>3 || in[3]) return 0;
    *remaining=in[2]; return 1;
}
#endif

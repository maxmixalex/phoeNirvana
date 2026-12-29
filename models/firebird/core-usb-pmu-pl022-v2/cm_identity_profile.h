/* CM-CAS and CX identity profiles; host configuration, not guest state. */
#ifndef PN_CM_IDENTITY_PROFILE_H
#define PN_CM_IDENTITY_PROFILE_H
#include <stdint.h>
#include <string.h>
#define PN_CM_IDENTITY_LEGACY_SNAPSHOT_VER 0x504e0105u
#define PN_CM_IDENTITY_SNAPSHOT_VER 0x504e0106u
#define PN_CX_LED_SNAPSHOT_VER 0x504e0107u
enum { PN_CM_IDENTITY_UNSET=0, PN_CM_IDENTITY_BASELINE=1, PN_CM_IDENTITY_OBSERVED=2, PN_CX_IDENTITY=3, PN_CX2_IDENTITY=4, PN_CM_NONCAS=5 };
typedef struct pn_cm_identity_tag { uint32_t words[8]; } pn_cm_identity_tag;
static inline int pn_cm_identity_valid(uint32_t profile) {
    return profile==PN_CM_NONCAS || profile==PN_CM_IDENTITY_BASELINE || profile==PN_CM_IDENTITY_OBSERVED || profile==PN_CX_IDENTITY || profile==PN_CX2_IDENTITY;
}
static inline int pn_identity_matches(uint32_t profile, uint32_t product, uint32_t flags, uint32_t size) {
    if(profile == PN_CX2_IDENTITY)
        return size == (64u << 20) && (((product & ~0xfu) == 0x1d0u && flags == 0u) ||
             ((product & ~0xfu) == 0x1c0u && flags == 1u) ||
             ((product & ~0xfu) == 0x1e0u && flags == 2u));
    if(profile == PN_CX_IDENTITY)
        return size == (64u << 20) && (((product & ~0xfu) == 0x100u && flags == 0u) ||
             ((product & ~0xfu) == 0x0f0u && flags == 1u));
    if(profile == PN_CM_NONCAS)
        return (product & ~0xfu) == 0x120u && flags == 2u && size == (32u << 20);
    return pn_cm_identity_valid(profile) && (product & ~0xfu) == 0x110u &&
           flags == 3u && size == (32u << 20);
}
static inline uint32_t pn_identity_user_lo(uint32_t profile) {
    if(profile == PN_CM_NONCAS) return 0x10107u;
    return profile == PN_CX_IDENTITY || profile == PN_CX2_IDENTITY ? 0u : 2u;
}
/* The family and the silicon high byte are independent of the enclosure. */
#ifdef __cplusplus
extern "C" {
#endif
extern uint32_t pn_cx_asic;
#ifdef __cplusplus
}
#endif
static inline uint32_t pn_cm_identity_asic(uint32_t profile) {
    if (profile == PN_CX2_IDENTITY) return 0x202u;
    if (profile == PN_CX_IDENTITY) return pn_cx_asic;
    return profile==PN_CM_IDENTITY_OBSERVED ? 0x10000101u : 0x00000101u;
}
static inline uint32_t pn_cm_identity_user_hi(uint32_t profile) {
    if(profile == PN_CX_IDENTITY || profile == PN_CX2_IDENTITY) return 0;
    if(profile == PN_CM_NONCAS) return 0x88000001u;
    return profile==PN_CM_IDENTITY_OBSERVED ? 0x8c001cc4u : 0x8c000000u;
}
static inline const char *pn_cm_identity_name(uint32_t profile) {
    if(profile == PN_CX2_IDENTITY) return "cx2";
    if(profile == PN_CX_IDENTITY) return "cx";
    if(profile == PN_CM_NONCAS) return "cm";
    return profile==PN_CM_IDENTITY_OBSERVED ? "observed-cm-cas-20261205" :
        profile==PN_CM_IDENTITY_BASELINE ? "baseline-cm-cas" : "unset";
}
static inline int pn_cm_identity_make_tag(uint32_t profile,pn_cm_identity_tag *tag) {
    if(!pn_cm_identity_valid(profile)) return 0;
    const uint32_t words[8]={0x44494e50u,1u,(profile == PN_CX_IDENTITY || profile == PN_CX2_IDENTITY) ? 64u : 32u,profile,
        pn_cm_identity_asic(profile),pn_identity_user_lo(profile),pn_cm_identity_user_hi(profile),0u};
    memcpy(tag->words,words,sizeof words); return 1;
}
static inline int pn_cm_identity_check_tag(uint32_t profile,const pn_cm_identity_tag *tag) {
    pn_cm_identity_tag expected;
    return pn_cm_identity_make_tag(profile,&expected) && !memcmp(&expected,tag,sizeof expected);
}
#endif

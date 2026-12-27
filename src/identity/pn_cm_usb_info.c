/* SPDX-License-Identifier: MIT
 * Adapt About and getNodeInfo at their presentation boundaries. Neither
 * first-generation board supplies the CX II configuration getters. Preserve
 * the guest's serial, protocol, PID, descriptors and global hardware APIs.
 */
#include "pn_cm_usb_info.h"
#ifdef PN_NODE_INFO
#include "guest_identity.h"
extern int pn_native_product_id(uint8_t* text, unsigned capacity);
#pragma GCC target("thumb")
extern uint32_t pn_native_get_node_info(void* node);
#else
extern int pncm31_service_identity(uint32_t* product, uint32_t* revision);
#endif

static int digit(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
}
static uint8_t hex(uint32_t n) {
    n &= 15u;
    return (uint8_t)(n < 10u ? '0' + n : 'A' + n - 10u);
}
static uint32_t check(const uint8_t* s, uint32_t n) {
    uint32_t c = 0x37a52d19u;
    while (n--) {
        c ^= (uint32_t)*s++ << 24;
        for (unsigned i = 0; i < 8; i++)
            c = (c << 1) ^ ((0u - (c >> 31)) & 0x04c11db7u);
    }
    return ~c;
}
static void write_hex(uint8_t* s, uint32_t value, uint32_t n) {
    while (n) {
        s[--n] = hex(value);
        value >>= 4;
    }
}

/* Both native callers supply a 27-character formatted ID. The unit
 * serial comes from the guest's hardware service on this invocation.
 * Only the board prefix and its dependent check can change. */
static int label_id(uint8_t* old, const uint8_t* serial, uint32_t product, uint32_t revision) {
    /* Refuse an incomplete native serial/product result. No partial identity
     * is published if its serial or its original check has been corrupted. */
    if (old[27])
        return -1;
    for (unsigned i = 0; i < 16; i++)
        if (serial && serial[i] != old[i + 3])
            return -1;
    for (unsigned i = 0; i < 27; i++)
        if (!digit(old[i]))
            return -1;
    uint32_t observed = 0;
    for (unsigned i = 19; i < 27; i++)
        observed = (observed << 4) |
                   (old[i] <= '9' ? (uint32_t)(old[i] - '0') : (uint32_t)(old[i] - 'A') + 10u);
    if (check(old, 19) != observed)
        return -1;
    if (product > 255u || revision > 65535u)
        return -1;
    write_hex(old, (product << 4) | (revision & 15u), 3);
    write_hex(old + 19, check(old, 19), 8);
    return 0;
}

#ifdef PN_NODE_INFO
__attribute__((target("arm"))) int pn_guest_product_id(uint8_t* dst, unsigned capacity) {
    int length = pn_native_product_id(dst, capacity);
    uint32_t product, revision;
    if (length == 27 && capacity >= 28 && pn_guest_board(&product, &revision))
        (void)label_id(dst, 0, product, revision);
    return length;
}
#endif

int pncu_apply_identity(void* node, uint32_t bytes, uint32_t product, uint32_t revision) {
    uint8_t* p = node;
    if (!p || bytes < PNCU_NODE_MIN_BYTES || revision > 0xffffu)
        return -1;
#ifdef PN_NODE_INFO
    /* Stock DI type is not the manufacturing product number. */
    static const uint8_t types[] = {0x0f, 0x1f, 0x10, 0x20};
    const char* name = pn_guest_usb_name(product);
    if (!name || product - 0x0fu >= sizeof(types))
        return -1;
    const uint8_t device_type = types[product - 0x0fu];
#else
    if (product != 0x11u)
        return -1;
    const char* name = "TI-Nspire CM CAS";
    const uint8_t device_type = 0x10;
#endif
    if (p[0x51] || label_id(p + 0x62, p + 0x41, product, revision))
        return -1;
    for (unsigned i = 0; i < 4; i++)
        p[0x30 + i] = (uint8_t)(revision >> (8 * i));
    p[0x40] = device_type;
    for (unsigned i = 0; i < 64; i++)
        p[0x97 + i] = *name ? (uint8_t)*name++ : 0;
    return 0;
}

#ifdef PN_NODE_INFO
__attribute__((target("arm"))) uint32_t pn_guest_get_node_info(void* node) {
    uint32_t result = pn_native_get_node_info(node), product, revision;
    if (pn_guest_board(&product, &revision))
        (void)pncu_apply_identity(node, PNCU_NODE_MIN_BYTES, product, revision);
    return result;
}
#else
uint32_t pncm_usb_get_node_info_c(void* node) {
    uint32_t result = ((uint32_t (*)(void*))(uintptr_t)0x1003a610u)(node);
    uint32_t product, revision;
    if (!pncm31_service_identity(&product, &revision))
        (void)pncu_apply_identity(node, PNCU_NODE_MIN_BYTES, product, revision);
    return result;
}
#endif

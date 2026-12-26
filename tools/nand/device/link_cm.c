/* SPDX-License-Identifier: MIT
 * CM-C CAS OS 3.1.0.392 with legacy Ndless. This ABI predates the modern
 * NavNet SDK slots. Keep all direct calls in this adapter.
 */
#include "link.h"
#define ABI(address, type) ((type)(uintptr_t)(address))

int link_available(uint32_t os_word) {
    if (os_word != 0x102dc6b0)
        return 0;
    static const uint32_t entry[][2] = {{0x1006f24c, 0xe92d4070}, {0x1006f5d0, 0xe92d47f0},
                                        {0x1006f8fc, 0xe52de004}, {0x1006f938, 0xe92d4ff0},
                                        {0x10070db4, 0xe92d4ff0}, {0x10072ca8, 0xe92d40f0},
                                        {0x10073ae4, 0xe92d4ff0}, {0x10074040, 0xe92d4030},
                                        {0x10079434, 0xe59f3080}, {0x10079500, 0xe92d4030}};
    for (unsigned i = 0; i < sizeof(entry) / sizeof(entry[0]); i++)
        if (*(const volatile uint32_t*)(uintptr_t)entry[i][0] != entry[i][1])
            return 0;
    return 1;
}
uint32_t link_max(handle ch) {
    return ABI(0x1006f8fc, uint32_t (*)(handle))(ch);
}
handle nn_create(void) {
    return ABI(0x10079500, handle (*)(void))();
}
int16_t nn_destroy(handle op) {
    return ABI(0x10079434, int16_t (*)(handle))(op);
}
int16_t nn_first(handle op) {
    return ABI(0x10074040, int16_t (*)(handle))(op);
}
int16_t nn_next(handle op, handle* node) {
    return ABI(0x1006f5d0, int16_t (*)(handle, handle*))(op, node);
}
int16_t nn_end(handle op) {
    return ABI(0x1006f24c, int16_t (*)(handle))(op);
}
int16_t nn_open(handle node, uint32_t port, handle* ch) {
    return ABI(0x10072ca8, int16_t (*)(handle, uint32_t, handle*))(node, port, ch);
}
int16_t nn_close(handle ch) {
    return ABI(0x10073ae4, int16_t (*)(handle))(ch);
}
int16_t nn_send(handle ch, const void* data, uint32_t bytes) {
    return ABI(0x10070db4, int16_t (*)(handle, const void*, uint32_t))(ch, data, bytes);
}
int16_t nn_recv(handle ch, uint32_t ms, void* data, uint32_t bytes, uint32_t* got) {
    return ABI(0x1006f938, int16_t (*)(handle, uint32_t, void*, uint32_t, uint32_t*))(ch, ms, data,
                                                                                      bytes, got);
}

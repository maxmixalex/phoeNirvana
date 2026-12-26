/* SPDX-License-Identifier: MIT */
#include "cx_stage.h"
#include "selection.h"
#define REPORT ((volatile unsigned*)0x13c10000u)
#define RESERVE (23u << 20)
extern void* stock_alloc(unsigned);
extern void stage_free(void*);
/* Test fixture lives at the top of a scratch window in this snapshot only.
 * Never write the supplied file over the fixture if the heap has moved. */
void* stage_alloc(unsigned bytes) {
    void* ptr = stock_alloc(bytes);
    if (ptr && ((uintptr_t)ptr > 0x13c00000u - bytes)) {
        stage_free(ptr);
        return 0;
    }
    return ptr;
}
__attribute__((section(".entry"))) void run(void) {
    struct cx_stage stage = {0};
    void* head = stage_alloc(1024u << 10);
    REPORT[0] = (unsigned)head;
    if (!head)
        return;
    int rc = cx_stage_probe(&stage, SELECTED_LAUNCHER, SELECTED_NAME, RESERVE);
    REPORT[1] = (unsigned)rc;
    REPORT[2] = (unsigned)stage.allocation;
    REPORT[3] = (unsigned)stage.data;
    REPORT[4] = stage.size;
    if (!rc) {
        if (stage.size >= 22528 + 68) {
            REPORT[5] = *(uint32_t*)stage.data;
            REPORT[6] = *(uint32_t*)(stage.data + 22528 + 64);
        }
        REPORT[7] = stage.data[stage.size - 1];
        volatile uint8_t* last = stage.data + RESERVE - 1;
        *last = 0xca;
        REPORT[8] = *last;
        cx_stage_release(&stage);
        REPORT[9] = (unsigned)stage.allocation;
    }
    stage_free(head);
    /* Keep the middle 1 MiB occupied, leaving a hole at the start of the
     * free area. Ask the real allocator about both sizes, never touch them. */
    void* hole = stock_alloc(4u << 20);
    void* busy = stock_alloc(1u << 20);
    REPORT[11] = (unsigned)hole;
    REPORT[12] = (unsigned)busy;
    if (hole)
        stage_free(hole);
    void* large = stock_alloc(RESERVE + 4095u);
    REPORT[13] = (unsigned)large;
    if (large)
        stage_free(large);
    void* small = stock_alloc((12u << 20) + 4095u);
    REPORT[14] = (unsigned)small;
    if (small)
        stage_free(small);
    if (busy)
        stage_free(busy);
    REPORT[10] = 100;
}

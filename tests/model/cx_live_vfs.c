/* SPDX-License-Identifier: MIT
 * Model-only fixture. Run on a stopped stock GUI task with a private NAND delta. */
#include "pn_live_vfs.h"
#include "pn_stage_record.h"

struct report {
    struct pnl_live_context live;
    struct pnl_live_cpu after;
    uint32_t notes[4], count;
    int32_t status;
    int32_t occupied;
    int32_t reopened;
};
extern struct report result;

void pn_stage_note(uint32_t stage, uint32_t tag, uint32_t detail) {
    (void)detail;
    if (stage == PN_STAGE_DISPLAY_CAPTURE && result.count < 4)
        result.notes[result.count++] = tag;
}

void pn_stage_failure(uint32_t error, uint32_t reason, uint32_t detail) {
    (void)error;
    (void)detail;
    result.status = (int32_t)reason;
}

void __attribute__((section(".entry"))) start(void) {
    static const char name[] = "A:\\documents\\pn-live-test.tns";
    typedef int32_t (*open_file)(uint16_t, const char*, uint16_t, uint16_t);
    typedef int32_t (*close_file)(int32_t);
#ifdef PN_UNIFIED
    extern uint32_t pnl_live_rel_entry(unsigned);
    open_file open = (open_file)pnl_live_rel_entry(4);
    close_file close = (close_file)pnl_live_rel_entry(8);
#else
    open_file open = (open_file)PN_STOCK31_OPEN;
    close_file close = (close_file)PN_STOCK31_CLOSE;
#endif
    /* A regular file in the model must prevent detach, even with the
     * stock debug stream active. Its owner must still be able to close. */
    result.status = -1;
    int32_t fd = open(0, name, 0x102, 0x100);
    if (fd < 0)
        return;
    result.occupied = pnl_live_begin(&result.live);
    if (result.occupied != PNL_LIVE_HANDLES || result.live.log_paused ||
        result.live.unmount_called || close(fd))
        return;
    result.status = pnl_live_begin(&result.live);
    if (!result.status)
        pnl_live_restore(&result.live);
    pnl_live_cpu_read(&result.after);
    if (!result.status) {
        fd = open(0, name, 2, 0x100);
        result.reopened = fd >= 0 && !close(fd);
    }
}

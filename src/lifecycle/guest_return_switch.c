/* SPDX-License-Identifier: MIT
 * Route the existing Settings exit command through the guest's native
 * three-button dialog. Keep document close, Nest and all shutdown checks. */
#include "switch_bindings.h"
#include <stdint.h>

#define FN(type, address) ((type)(uintptr_t)(address))
#define REQUEST (*(volatile uint32_t*)(uintptr_t)PN_SWITCH_REQUEST)
enum { IDLE, REQUESTED, PICKING = 3 };
enum { ACCEPT = 0x13ef, CANCEL = 0x13f0, STOCK = 0x13f1 };

void pn_exit_activate(void* parent, uint32_t command, uint32_t event) {
    FN(void (*)(void*, uint32_t, uint32_t), PN_RETURN_ACTIVATE)(parent, command, event);
    /* Native activation returns on a canceled document close or Nest
     * prompt. Do not carry a previously chosen destination forward. */
    REQUEST = IDLE;
}

static const uint16_t* next(const uint16_t* text) {
    while (*text)
        ++text;
    return text + 1;
}

__attribute__((aligned(4))) int pn_switch_confirm(void* parent, const uint16_t* title,
                                                  const uint16_t* message, uint32_t* config) {
    /* question, Boot Menu, Host OS and Cancel are packed in locale order.
     * The native UI focuses its first button and binds Esc to the last.
     * Unrecognized or failed dialog results always cancel. */
    typedef int (*dialog)(void*, const uint16_t*, const uint16_t*, const uint16_t*, unsigned,
                          const uint16_t*, unsigned, const uint16_t*, unsigned, uint32_t*);
    const uint16_t* boot = next(message);
    const uint16_t* stock = next(boot);
    const uint16_t* cancel = next(stock);
    int r = FN(dialog, PN_EXIT_DIALOG)(parent, title, message, boot, ACCEPT, stock, STOCK, cancel,
                                       CANCEL, config);
    REQUEST = r == ACCEPT ? REQUESTED : IDLE;
    return r == ACCEPT || r == STOCK ? ACCEPT : CANCEL;
}

#include "../launcher_v2/warm_layout.h"
#ifdef PN_CM_STOP
#include "cm24_outer_return.h"
typedef struct pnret_cm24_outer_receipt receipt;
#else
#include "cx64/cx64_outer_return.h"
typedef struct pnret_cx64_outer_receipt receipt;
#endif
#define WORD(a) (*(volatile uint32_t*)(uintptr_t)(a))

/* Called only on the retained launcher stack after the final target read,
 * even if that read failed. The ordinary outer function still owns the full
 * close, release, heap and lock proof. Never resume the retired OS. */
static int retired_close(void) {
    receipt* r = (receipt*)(uintptr_t)PN_OUTER_RECEIPT;
    if (REQUEST != PN_RETIRING || WORD(PN_COOPERATIVE_WINDOW) ||
        FN(int (*)(receipt*), PN_OUTER_CLOSE)(r) || r->stage != 3 || r->result || r->proof != 0x7f)
        return 0;
#ifdef PN_CM_STOP
    if (FN(int (*)(void), PN_CM_STOP)()) {
        r->result = PNOUT_ERR_RESTART;
        return 0;
    }
#endif
    return 1;
}

/* The caller has detached every guest filesystem. Only a confirmed target
 * may retire the current guest. A canceled picker resumes normal shutdown.
 * The cooperative window must be idle: its old owner could enable IRQs
 * while resident storage is working. Keep the task record used by the
 * outer proof out of the launcher's input and scratch region. */
void pn_switch_after_detach(void) {
    typedef int (*prepare)(unsigned, unsigned, unsigned, unsigned);
    if (REQUEST != REQUESTED || WORD(PN_COOPERATIVE_WINDOW))
        return;
    /* We have committed to leaving this desktop. Stop only its vertical
     * compare requests, drain an already armed compare and hide the old
     * wait cursor. The launcher owns the current panel until restart. */
    REQUEST = PICKING;
    WORD(0xc000001c) &= ~8u;
    WORD(0xc0000028) = 8u;
    WORD(0xc0000c00) &= ~1u;
    if (FN(prepare, PN_SWITCH_PREPARE)(PN_SWITCH_MALLOC, PN_SWITCH_FREE, PN_WATCHDOG_POLL,
                                       PN_TOUCHPAD_READ) != 0x5254)
        return;
    if (!FN(int (*)(void), PN_OUTER_CONTEXT)() || !FN(int (*)(void), PN_OUTER_GATEWAY)() ||
        WORD(PN_COOPERATIVE_WINDOW))
        return;
    unsigned task = WORD(PN_INNER_TASK);
    if (task < PW_LIMIT && task + 0x1cu > PW_INPUT)
        return;
    REQUEST = PN_RETIRING;
    FN(void (*)(int (*)(void)), PN_SWITCH_RETIRE)(retired_close);
    __builtin_unreachable();
}

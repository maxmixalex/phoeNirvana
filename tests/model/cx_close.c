/* Model-only test. Guest mounts, task and logger receipts are synthetic.
 * Disk aliases, MMU switches, close, unmount and CX REL/FX release are real
 * ARM calls against a disposable Firebird overlay. */
#include "cx64_inner_return.h"
#include "cx64_outer_return.h"
#include "gateway.h"
#include "outer_bindings.h"
#include "pn_guest_lifecycle64.h"
#include "pnvb_block.h"
extern int pnsi_model_transfer(void*, uint32_t, uint32_t, void*, uint32_t);
extern int32_t pn_cx_release_host(void);
extern volatile uint32_t pnsg_calls, pnsg_closed, pnsg_fault;
#define WORD(a) (*(volatile uint32_t*)(uintptr_t)(a))
#define REPORT ((volatile uint32_t*)0x13310000)
#define BUFFER ((uint8_t*)0x13320000)
#define CHECK(s, x)                                                                                \
    do {                                                                                           \
        REPORT[0] = (s);                                                                           \
        if (!(x))                                                                                  \
            return;                                                                                \
    } while (0)

static void detached_fixture(void) {
    struct pnret_cx64_inner_receipt* i = &pnret_cx64_inner_receipt;
    i->magic = 0x34524950;
    i->task = 0x13318000;
    i->stage = 6;
    i->logger.state = 2;
    i->sync.task = i->logger.task = i->task;
    pnlog_cx64_closes.calls = 1;
    i->logger.close_after = 1;
    i->lease.teardown_transferred = 1;
    i->sync.commit_called = 1;
    i->unmounted = 0x0e91; /* A E H J K L */
    i->removed = 0x03fb;
    WORD(PNGL_CURRENT) = i->task;
    WORD(PNGL_EXECUTE) = i->task;
    WORD(PNGL_LOG_CLOSED) = 1;
    *(volatile uint8_t*)PNGL_LOGGER_STATE = 7;
    for (unsigned j = 0; j < 8; j++) {
        WORD(PNGL_VFS + 40 * j + 12) = 0x53454d41;
        WORD(PNGL_VFS + 40 * j + 24) = 1;
    }
}

void run_test(void) {
    pnvb_device disk;
    struct pnret_cx64_inner_receipt* i = &pnret_cx64_inner_receipt;
    struct pnret_cx64_outer_receipt* o = &pnret_cx64_outer_receipt;
    int (*close_disk)(uint16_t) = (void*)PNOUT_FX_CLOSE;
    CHECK(1, !pnvb_init(&disk, pnsi_model_transfer, 0, pnsg_config.sectors, (uintptr_t)BUFFER,
                        (uintptr_t)BUFFER + 8192));
    CHECK(2, !pnvb_bind(&disk) && !pnvb_fx_open(0, 0, 0));
    CHECK(3, !pnvb_fx_io(0, 0, BUFFER, 4, 1));
    CHECK(4, WORD(BUFFER + 64) == 0x5453414d);
    /* The fixture gives the aliases distinct native descriptors, including 0. */
    WORD(PNOUT_HANDLES) = 0;
    WORD(PNOUT_HANDLES + 4) = 1;
    CHECK(5, !close_disk(1) && !close_disk(0) && disk.syncs == 2);
    CHECK(6, WORD(PNOUT_HANDLES) == UINT32_MAX && WORD(PNOUT_HANDLES + 4) == UINT32_MAX);
    /* Match the context of the native caller, with no interrupt sources installed. */
    __asm__ volatile("mrs r1,cpsr\n bic r1,r1,#0xc0\n msr cpsr_c,r1" ::: "r1", "memory");
    CHECK(7, pn_cx_release_host() == PNOUT_ERR_CONTEXT && pnsg_calls == 4);
    detached_fixture();
    pnlog_cx64_closes.sticky_error = 1;
    CHECK(12, pn_cx_release_host() == PNOUT_ERR_CONTEXT && pnsg_calls == 4);
    pnlog_cx64_closes.sticky_error = 0;
    i->removed &= ~(1u << 9);
    CHECK(13, pn_cx_release_host() == PNOUT_ERR_CONTEXT && pnsg_calls == 4);
    i->removed |= 1u << 9;
    REPORT[1] = (uint32_t)pn_cx_release_host();
    REPORT[2] = o->stage;
    REPORT[3] = o->proof;
    REPORT[4] = pnsg_calls;
    REPORT[5] = o->controller;
    REPORT[6] = o->nand;
    CHECK(8, REPORT[1] == 0 && o->stage == 3 && o->proof == 0x7f && o->physical_state == 4);
    CHECK(9, pnsg_closed && !pnsg_fault && pnsg_calls == 5);
    CHECK(10, pn_cx_release_host() == PNOUT_ERR_CONTEXT && pnsg_calls == 5);
    CHECK(11, pnvb_fx_io(0, 0, BUFFER, 1, 1) == PNVB_IO_ERROR && pnsg_calls == 5);
    REPORT[0] = 100;
}

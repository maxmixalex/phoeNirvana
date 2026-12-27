/* SPDX-License-Identifier: MIT
 * The caller supplies the linked symbol prefix. The guest ABI selects
 * the native services independently of that prefix. */
#include "../save_service/pn_guest_lifecycle64.h"

#define FN(type, address) ((type)(uintptr_t)(address))
#define WORD(address) (*(volatile uint32_t*)(uintptr_t)(address))
#define CLOSED WORD(PNGL_LOG_CLOSED)
#define EVENTS WORD(PNGL_LOG_EVENTS)
#define LOGGER PNGL_LOGGER
volatile struct PNLOG(close_record) PNLOG(closes);

static uint32_t task_context(void) {
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    if (((cpsr & 31u) != 0x13u && (cpsr & 31u) != 0x1fu) || (cpsr & 0xc0u))
        return 0;
    return FN(uint32_t (*)(void), PNG_CURRENT_TASK)();
}

void PNLOG(close_stream)(void) {
    if (CLOSED)
        return;
    uint32_t file = WORD(PNGL_LOG_STREAM);
    PNLOG(closes).flush_status = FN(int32_t (*)(uint32_t), PNG_FFLUSH)(file);
    PNLOG(closes).close_status = FN(int32_t (*)(uint32_t), PNG_FCLOSE)(file);
    if (PNLOG(closes).flush_status || PNLOG(closes).close_status)
        PNLOG(closes).sticky_error = 1;
    ++PNLOG(closes).calls;
    CLOSED = 1;
}

int32_t PNLOG(pause)(struct PNLOG(receipt) * r) {
    if (!r || r->state)
        return PNLOG_BUSY;
    r->task = task_context();
    if (!r->task || r->task == LOGGER || WORD(LOGGER + 12) != 0x5441534bu ||
        WORD(LOGGER + 0x5c) != PNGL_LOG_ENTRY)
        return r->result = PNLOG_CONTEXT;
    if (CLOSED || !(EVENTS & 1u))
        return r->result = PNLOG_BUSY;
    r->state = 1; /* A failed request cannot be retried here. */
    r->close_before = PNLOG(closes).calls;
    r->pause_status = FN(int32_t (*)(uint32_t, uint32_t), PNGL_LOG_PAUSE)(4, 200);
    r->close_after = PNLOG(closes).calls;
    r->paused_events = EVENTS;
    r->paused_task_state = *(volatile uint8_t*)(uintptr_t)(LOGGER + 0x18);
    if (r->pause_status)
        return r->result = PNLOG_REQUEST;
    if (PNLOG(closes).sticky_error || r->close_after != r->close_before + 1u)
        return r->result = PNLOG_CLOSE;
    if (CLOSED != 1 || (r->paused_events & 1u) || r->paused_task_state != 7u)
        return r->result = PNLOG_STATE;
    r->state = 2;
    return r->result = 0;
}

int32_t PNLOG(resume)(struct PNLOG(receipt) * r) {
    if (!r || r->state != 2 || r->result || !r->task || task_context() != r->task)
        return PNLOG_CONTEXT;
    /* Native resume sets bit 1, queues command 1 and awaits its ACK. */
    r->state = 3;
    r->resume_status = FN(int32_t (*)(void), PNGL_LOG_RESUME)();
    if (r->resume_status || CLOSED || !(EVENTS & 1u) || !WORD(PNGL_LOG_STREAM))
        return r->result = PNLOG_RESUME;
    r->state = 4;
    return r->result = 0;
}

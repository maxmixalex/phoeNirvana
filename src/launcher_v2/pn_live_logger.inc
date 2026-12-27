/* SPDX-License-Identifier: MIT
 * Stock logger on the original CX. Only called with IRQ/FIQ masked and
 * after the current task and stock entry points have been validated. */
static uint32_t logger_owner(struct pnl_live_context* c) {
    /* The worker has to be asleep on its own empty message queue. No
     * product code, log filename, file number or heap address is fixed. */
    if (word(c, pnl_native()->v_log_state + 0x18) != 1 || word(c, pnl_native()->v_log_state + 0x1c) ||
        word(c, pnl_native()->v_log_queue + 12) != 0x51554555u || word(c, pnl_native()->v_log_queue + 0x20))
        return 0;
    uint32_t wait = word(c, pnl_native()->v_log_queue + 0x44);
    if (!span(wait, 20, RAM_BASE, RAM_END) || word(c, wait + 12) != pnl_native()->v_log_queue)
        return 0;
    uint32_t worker = word(c, wait + 16);
    if (!span(worker, 0x70, RAM_BASE, RAM_END) || worker == c->task ||
        word(c, worker + 12) != 0x5441534bu || byte(c, worker + 0x18) != 4 ||
        word(c, worker + 0x5c) != pnl_native()->v_log_worker || word(c, worker + 0x6c) != wait)
        return 0;
    /* Resolve stdio -> VFS descriptor -> REL handle. Do not retire a
     * user stream, even if it is the only file on the volume. */
    uint32_t file = word(c, pnl_native()->v_log_stream);
    if (!span(file, 0x44, RAM_BASE, RAM_END))
        return 0;
    uint32_t fd = word(c, file + 4);
    if (fd < 3 || fd >= 13)
        return 0;
    uint32_t slot = word(c, pnl_native()->v_log_descriptors + 4 * fd);
    if (slot >= 10)
        return 0;
    for (unsigned i = 0; i < 10; ++i)
        if ((word(c, pnl_native()->v_files + 16 * i + 8) & 1u) != (i == slot))
            return 0;
    uint32_t table = word(c, pnl_native()->v_table_slot);
    if (!span(table, 12, RAM_BASE, RAM_END) || word(c, pnl_native()->v_files + 16 * slot + 4) != pnl_native()->v_mounts)
        return 0;
    uint32_t handle = word(c, pnl_native()->v_files + 16 * slot);
    uint32_t entries = word(c, table + 4), count = half(c, table + 8);
    if (count > 256 || handle >= count || !span(entries, count * 0x368, RAM_BASE, RAM_END))
        return 0;
    for (unsigned i = 0; i < count; ++i)
        if (!!word(c, entries + 0x368 * i + 0x35c) != (i == handle))
            return 0;
    if (word(c, entries + 0x368 * handle + 0x364) != worker || c->error)
        return 0;
    return worker;
}

static void logger_resume(struct pnl_live_context* c) {
    if (!c->log_paused || c->log_resumed)
        return;
    /* Queue command 1 and wait for the stock worker's ACK. Reopening
     * from the GUI task would transfer ownership to the wrong thread. */
    int32_t rc = 0;
    if (word(c, pnl_native()->v_log_state + 0x1c)) {
        pnl_live_interrupts(0);
        rc = ((int32_t (*)(uint32_t, uint32_t))pnl_native()->v_log_request)(1, 200);
        pnl_live_interrupts(0xc0u);
    }
    if (rc || word(c, pnl_native()->v_log_state + 0x1c) || !word(c, pnl_native()->v_log_stream))
        pnl_live_uncertain(c, PNL_LIVE_LOGGER, (uint32_t)rc);
    c->log_resumed = 1;
}

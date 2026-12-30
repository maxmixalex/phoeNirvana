/* SPDX-License-Identifier: MIT
 * The same launcher can stage a target via the read-only resident gateway.
 * The caller must keep host transfers blocked and pin all staging pages.
 * This file does not detach the running guest. */
#include "pn_switch.h"
#include "pn_switch_io.h"
#include "boot_package.h"
#include <string.h>

static int same_path(const char* first, const char* second) {
    for (unsigned i = 0; i < 128; i++) {
        if (first[i] != second[i])
            return 0;
        if (!first[i])
            return 1;
    }
    return 0;
}
int pn_switch_recheck(struct pn_disk_progress* ui, const struct pn_switch_plan* plan) {
    unsigned slot;
    return ui && plan && plan->bytes && plan->product == ui->product &&
           plan->instance == ui->instance_id && plan->os == ui->os_id &&
           same_path(ui->live, plan->disk) && same_path(ui->payload, plan->payload) &&
           pn_switch_inspect(ui, &slot) && slot == plan->slot && plan->sparse == ui->sparse &&
           pn_switch_idle();
}
int pn_switch_stage(struct pn_disk_progress* ui, void* context, pn_switch_map map,
                    unsigned capacity, struct pn_switch_plan* out) {
    if (!out)
        return 0;
    memset(out, 0, sizeof(*out));
    unsigned slot;
    if (!map || !capacity || !pn_switch_inspect(ui, &slot))
        return 0;
    unsigned bytes = pn_boot_length(ui);
    if (!bytes || bytes > capacity)
        return 0;
    struct pn_switch_plan target = {.bytes = bytes,
                                    .slot = slot,
                                    .instance = ui->instance_id,
                                    .os = ui->os_id,
                                    .product = ui->product,
                                    .sparse = ui->sparse};
    memcpy(target.disk, ui->live, sizeof(target.disk));
    memcpy(target.payload, ui->payload, sizeof(target.payload));
    if (pn_read_boot_scatter(ui, context, map, bytes) || !pn_switch_recheck(ui, &target))
        return 0;
    *out = target;
    return 1;
}

int pn_switch_settle(struct pn_disk_progress* ui, struct pn_switch_plan* plan,
                     const struct pn_switch_settlement* steps, void* context) {
    /* Keep the source mounted. The native close dialog owns save/discard
     * decisions. A cancellation invalidates the staged plan immediately. */
    if (!plan)
        return 0;
    if (!steps || !steps->close_documents || !steps->finish_nest || !steps->flush_volume ||
        !pn_switch_recheck(ui, plan) || steps->close_documents(context) ||
        steps->finish_nest(context) || steps->flush_volume(context) ||
        !pn_switch_recheck(ui, plan)) {
        memset(plan, 0, sizeof(*plan));
        return 0;
    }
    return 1;
}

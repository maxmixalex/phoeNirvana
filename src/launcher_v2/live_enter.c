/* SPDX-License-Identifier: MIT */
#include "pn_live_vfs.h"
int pnl_live_enter(const struct pn_compressed_handoff *handoff,
                    struct pn_quiesce_diagnostic *diagnostic) {
    struct pnl_live_context live;int result;
    if(!handoff||!diagnostic)return PNL_LIVE_ARGUMENT;
    for(uint32_t i=0;i<sizeof(*diagnostic);i++)((uint8_t *)diagnostic)[i]=0;
    result=pnl_live_begin(&live);
    if(result) {
        diagnostic->version=PN_QUIESCE_DIAG_VERSION;
        diagnostic->reason=live.detail;return result;
    }
    result=pn_compressed_enter(handoff,diagnostic);
    /* The retained assembly returns only before irreversible quiesce. No
     * free, dialog, stdio or scheduler restoration occurs while A is absent. */
    pnl_live_restore(&live);
    return result;
}

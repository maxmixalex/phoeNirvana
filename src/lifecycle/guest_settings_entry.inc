/* SPDX-License-Identifier: MIT
 * Replay the displaced Settings prologue before appending our own commands.
 */
#include "../save_service/pn_guest_ui64.h"
.syntax unified
.arm
.text
.balign 4
.global pnret_original_settings
.type pnret_original_settings,%function
pnret_original_settings:
    push {r4-r11,lr}
    sub sp,sp,#12
    ldr pc,=(PNGUI_SETTINGS + 8)
#ifdef PNRET_EMIT_LITERAL
.ltorg
#endif
.size pnret_original_settings,.-pnret_original_settings

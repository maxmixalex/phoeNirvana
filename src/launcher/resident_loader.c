/* SPDX-License-Identifier: MIT
 * Offline ordinary-PRG candidate. Reuse the unchanged, retained transition
 * implementation while replacing legacy outer-resource preparation with
 * read-only PNSC validation. The new preflight never admits the currently
 * unqualified live-stock filesystem handoff, so quiesce is not reached.
 * No installer, persistent hook, exploit or device deployment is supplied.
 */
#include "pn_launcher_preflight.h"
#define pn_prepare_direct_i_resources pn_launcher_preflight
#define pn_resource_error pn_launcher_error
#include "../../legacy/CM24/source/boot/src/compressed_loader.c"

/* SPDX-License-Identifier: MIT
 * Separate offline experiment; the frozen rejecting r2 candidate is intact.
 * The late entry wrapper runs only after all ordinary file closes, full
 * payload/PNSC validation and the retained RAM/device/display guards.
 */
#include "pn_live_vfs.h"
#include "pn_launcher_preflight.h"
#ifdef PN_DISK_FAMILY
#include "disk_family.h"
#include "disk_setup.h"
#endif
#define pn_prepare_direct_i_resources pnl_validate_container
#define pn_resource_error pn_launcher_error
#define pn_compressed_enter pnl_live_enter
#define pn_control_irqs pnl_control_irqs_exact
#ifdef PN_LAUNCH_ANIMATION
#define PN_PREPARE_RESOURCES(p,s,b,i) pnl_validate_container_progress(p,s,b,i,&animation.state)
#endif
#include "../../legacy/CM24/source/boot/src/compressed_loader.c"

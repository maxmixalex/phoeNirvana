/* SPDX-License-Identifier: MIT */
#ifndef PHOE_LAUNCHER_NEST_SETUP_CAPACITY31_H
#define PHOE_LAUNCHER_NEST_SETUP_CAPACITY31_H
#include "../nest/pn_nest_handoff.h"
/* Stock-owned Launcher only. The record must be the trusted native capture.
 * Existing directories require no capacity query or writes. A missing queue
 * requires one-directory headroom on the same actual mounted REL namespace.
 * This wrapper does not acquire resident or guest filesystem privileges. */
int pnnest_setup_capacity31(const struct pnnest_handoff *);
#endif

/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_SETUP31_H
#define PHOE_NEST_SETUP31_H
#include "pn_nest_handoff.h"
/* Launcher only, after trusted native root capture and before guest entry.
 * Ensure only the final nest directory under the existing launcher parent.
 * Return zero for an existing/created directory, -6101 for invalid authority,
 * -6104 for a file/type conflict, and -6102 for uncertain native I/O.
 * No source deletion, directory merge, cursor, or durability claim. */
int pnnest_setup31(const struct pnnest_handoff *);
#endif

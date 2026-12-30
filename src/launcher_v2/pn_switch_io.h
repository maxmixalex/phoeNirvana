/* SPDX-License-Identifier: MIT */
#ifndef PN_SWITCH_IO_H
#define PN_SWITCH_IO_H
#include "disk_setup.h"
/* Read-only binding for the existing launcher's selection and image readers.
 * A successful inspection never implies the target is ready for execution.
 * Before detach, run the complete scatter load, check the target again after
 * document/Nest settlement and discard all logical streams. */
int pn_switch_inspect(struct pn_disk_progress*, unsigned* slot);
int pn_switch_idle(void);
#endif

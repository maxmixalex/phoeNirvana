/* SPDX-License-Identifier: MIT */
#pragma once
#include "../nest/pn_nest_handoff.h"

/* Initial setup only records the launcher directory. Queue creation follows
 * selection of a named disk. No shared nest directory is created. */
int pnnest_cx_setup(struct pnnest_handoff*, const char* launcher_native, const char* docs_native);
int pnnest_cx_queues(struct pnnest_handoff*, const char* disk_name);
int pnnest_cx_capture(uint8_t* guest, const struct pnnest_handoff*);

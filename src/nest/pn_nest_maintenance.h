/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_MAINTENANCE_H
#define PHOE_NEST_MAINTENANCE_H
#include "pn_nest_rel31_scan.h"
#define PNNM_DIRECTORIES 512u
enum pnnm_result { PNNM_OK=0, PNNM_PENDING=-5930, PNNM_IO=-5931, PNNM_LIMIT=-5932 };
struct pnnm_work {
 char paths[PNNM_DIRECTORIES][256];
 uint8_t private_root[PNNM_DIRECTORIES];
 uint8_t uuid[16];
 uint32_t queued,current,documents,scanned,entries;
};
/* The independent stock-side recovery records are not inside the virtual
 * disk. A disk-only archive must therefore refuse while any such record or
 * owned source remains. This scan never creates, removes or renames a file.
 * The caller allocates/reclaims the workspace; nothing is resident. */
int pnnm_check(struct pnnm_work*,const uint8_t uuid[16],
 int (*scan)(const char*,pnnest_rel31_visit,void*));
#endif

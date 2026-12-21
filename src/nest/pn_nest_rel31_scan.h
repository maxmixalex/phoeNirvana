/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_REL31_SCAN_H
#define PHOE_NEST_REL31_SCAN_H
#include <stdint.h>
/* Read-only CM 3.1.0.392 REL enumeration. The callback runs while the original
 * volume lock is held: it may copy the entry, but must not call filesystem APIs.
 * Zero means complete enumeration AND successful native close/unlock. The
 * original lower status 18 is the only accepted end-of-directory result.
 * No original code is patched and no NU_Get_Next error is treated as EOF. */
typedef int (*pnnest_rel31_visit)(void *,const char *,uint32_t,uint32_t);
int pnnest_rel31_scan(const char *native_directory,pnnest_rel31_visit,void *);
#endif

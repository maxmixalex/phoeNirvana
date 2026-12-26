/* SPDX-License-Identifier: MIT */
#ifndef PHOE_LAUNCHER_NEST_SETUP_CAPACITY31_H
#define PHOE_LAUNCHER_NEST_SETUP_CAPACITY31_H
#include "../nest/pn_nest_handoff.h"
/* Stock-owned Launcher only. The record must be the trusted native capture.
 * Existing directories require no capacity query or writes. A missing queue
 * requires one-directory headroom on the same actual mounted REL namespace.
 * This wrapper does not acquire resident or guest filesystem privileges. */
int pnnest_setup_capacity31(const struct pnnest_handoff *);
/* Ordinary Ndless may supply exactly two leading slashes before the genuine
 * Documents path. Only that observed local spelling may lose one slash.
 * No network/device path, third leading slash or interior empty component
 * is accepted. The shared strict producer and its native identity checks are
 * unchanged. The pure argument helper writes its output pointer on success. */
int pnnest_launcher_argument31(const char *program,const char *documents,const char **normalized);
int pnnest_launcher_capture31(struct pnnest_handoff *,uint32_t,const char *,uint32_t);
#ifdef PN_DISK_FAMILY
/* Re-capture the checked native authority with a private queue for this disk. */
int pnnest_instance31(struct pnnest_handoff *,const char *,unsigned *);
#endif
#endif

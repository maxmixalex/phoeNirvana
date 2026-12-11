/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_TREE_H
#define PHOE_NEST_TREE_H
#include "pn_nest.h"
#define PNNEST_TREE_DEPTH 8u
#define PNNEST_TREE_ENTRIES 128u
struct pnnest_tree {
    char path[PNNEST_PATH_BYTES],name[PNNEST_PATH_BYTES];
    uint32_t cursor[PNNEST_TREE_DEPTH],length[PNNEST_TREE_DEPTH];
    uint32_t depth,entries,files,directories,bytes,calls;
    uint8_t inventory[32];
};
struct pnnest_tree_ops {
    /* Read-only index enumeration; names are single native UTF-8 components.
     * Both source filesystems remain exclusively leased across BOTH passes. */
    int (*next)(void *,const char *,uint32_t,char *,uint32_t *,uint32_t *);
    int (*poll)(void *);
    int (*admit)(void *,const char *,uint32_t,uint32_t);
    int (*directory)(void *,const char *);
    int (*file)(void *,const char *,uint32_t);
};
/* Preflight visit=0 performs no destination callback. visit=1 visits every
 * admitted child; the caller creates an exclusive top-level staging tree and
 * may publish it only if both inventory digests/counts match. All failures
 * retain source/staging, and no partial tree may be merged or published.
 * root must be an admitted top-level source leaf. No recursion or allocation. */
int pnnest_tree_walk(struct pnnest_tree *,const struct pnnest_tree_ops *,void *,const char *,int);
/* Current-lease cleanup only, after the caller has verified and durably
 * published the COMPLETE destination tree. The same callbacks remove files
 * and empty directories in postorder. The index remains on a deleted entry
 * because following entries may shift. Every failure stops immediately;
 * target and journal remain available for explicit recovery. */
int pnnest_tree_prune(struct pnnest_tree *,const struct pnnest_tree_ops *,void *,const char *);
#endif

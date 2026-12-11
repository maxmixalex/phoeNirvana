/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_STOCK31_PROTOCOL_H
#define PHOE_NEST_STOCK31_PROTOCOL_H
#include "pn_nest.h"
enum pnns_operation { PNNS_BEGIN=1,PNNS_WRITE=2,PNNS_VERIFY=3,PNNS_PUBLISH=4,PNNS_CANCEL=5,PNNS_STATUS=6,
 PNNS_TREE_BEGIN=7,PNNS_TREE_MKDIR=8,PNNS_TREE_PUBLISH=9,PNNS_TREE_CANCEL=10,PNNS_CAPACITY=11 };
/* TREE_BEGIN total is the exact number of child directories plus files, at
 * most127. offset is aggregate file bytes; bytes is the file count. Including
 * the staging root, directories=total+1-bytes. CAPACITY is read-only admission:
 * offset=file count, bytes=aggregate payload, total=directory count.
 * Subsequent names are relative to this exclusively created tree.
 * Only a complete, failure-free tree can be published; cancellation retains it. */
enum pnns_state { PNNS_IDLE=0,PNNS_WRITING=1,PNNS_VERIFYING=2,PNNS_SEALED=3,
                  PNNS_PUBLISHED_VERIFY=4,PNNS_COMPLETE=5,PNNS_RETAINED=6,PNNS_FAULT=7 };
struct pnns_request {
 uint32_t operation,sequence,offset,bytes,total;
 char name[PNNEST_PATH_BYTES];
 uint8_t data[PNNEST_BUFFER_BYTES];
 int32_t status,native_status;
 uint32_t state,completed,verified,source_delete_allowed;
};
_Static_assert(sizeof(struct pnns_request)==1324,"Nest destination request ABI");
#endif

/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_STOCK31_PROTOCOL_H
#define PHOE_NEST_STOCK31_PROTOCOL_H
#include "pn_nest.h"
enum pnns_operation { PNNS_BEGIN=1,PNNS_WRITE=2,PNNS_VERIFY=3,PNNS_PUBLISH=4,PNNS_CANCEL=5,PNNS_STATUS=6,
 PNNS_TREE_BEGIN=7,PNNS_TREE_MKDIR=8,PNNS_TREE_PUBLISH=9,PNNS_TREE_CANCEL=10,PNNS_CAPACITY=11,
 PNNS_FINISH=12,PNNS_IN_BEGIN=13,PNNS_IN_READY=14,PNNS_IN_PUBLISHED=15,
 PNNS_IN_REMOVE=16,PNNS_IN_CANCEL=17,PNNS_IN_PROBE=18,
 PNNS_IN_TREE_PROBE=19,PNNS_IN_TREE_BEGIN=20,PNNS_IN_TREE_DIR=21,PNNS_IN_TREE_FILE=22,
 PNNS_IN_TREE_FILE_END=23,PNNS_IN_TREE_READY=24,PNNS_IN_TREE_PUBLISHED=25,
 PNNS_IN_TREE_DELETE=26,PNNS_IN_TREE_FINISH=27,
 PNNS_REOPEN=28,PNNS_IN_REOPEN=29,PNNS_IN_ADOPT=30,PNNS_IN_RESTART_READY=31,
 PNNS_TREE_INSPECT=32,PNNS_IN_TREE_REOPEN=33,PNNS_TREE_REOPEN=34,PNNS_TREE_ADOPT=35,
 PNNS_PENDING_INSPECT=36,PNNS_PENDING_FINISH=37,
 PNNS_SELECT_ROUTE=38,PNNS_OUT_PROBE=39 };
/* Fixed, paired routes only. The guest supplies an enum, never a native root.
 * Route 0 retains old journal/target meaning. Routes 1 and 2 share the captured
 * host Documents target but bind distinct current/legacy guest source queues. */
enum pnns_route { PNNS_ROUTE_LEGACY=0, PNNS_ROUTE_CURRENT=1,
                  PNNS_ROUTE_LEGACY_SOURCE=2 };
enum pnnj_action { PNNJ_BEGIN=1,PNNJ_READY=2,PNNJ_PUBLISHED=3,PNNJ_REMOVED=4,
 PNNJ_FINISH=5,PNNJ_PROBE=6,PNNJ_CANCEL=7,PNNJ_ADOPT=8,
 PNNJ_RESTART_ALLOWED=9,PNNJ_RESTART_READY=10,PNNJ_INSPECT=11 };
/* TREE_BEGIN total is the exact number of child directories plus files, at
 * most127. offset is aggregate file bytes; bytes is the file count. Including
 * the staging root, directories=total+1-bytes. CAPACITY is read-only admission:
 * offset=file count, bytes=aggregate payload, total=directory count.
 * Subsequent names are relative to this exclusively created tree.
 * Only a complete, failure-free tree can be published; cancellation retains it. */
enum pnns_state { PNNS_IDLE=0,PNNS_WRITING=1,PNNS_VERIFYING=2,PNNS_SEALED=3,
                  PNNS_PUBLISHED_VERIFY=4,PNNS_COMPLETE=5,PNNS_RETAINED=6,PNNS_FAULT=7,PNNS_PENDING=8,PNNS_COMPARING=9 };
struct pnns_request {
 uint32_t operation,sequence,offset,bytes,total;
 char name[PNNEST_PATH_BYTES];
 uint8_t data[PNNEST_BUFFER_BYTES];
 int32_t status,native_status;
 uint32_t state,completed,verified,source_delete_allowed;
};
_Static_assert(sizeof(struct pnns_request)==1324,"Nest destination request ABI");
#endif

/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_JOURNAL31_H
#define PHOE_NEST_JOURNAL31_H
#include "pn_nest.h"
#include "pn_nest_stock31.h"
/* Native session journal. It reuses the portable engine's immutable phases,
 * exact-sized checksummed records and refusal to fall back across a gap/torn
 * record. It deliberately does NOT invent persistent object/revision IDs.
 * Removal authority exists only in the uninterrupted, exclusive live lease;
 * a newly mounted instance returns PENDING for every unfinished old intent.
 * A new live lease and content equality cannot establish the original source
 * generation. The native resident only adopts after source absence and full
 * target verification, for journal cleanup without a source-delete call. */
struct pnnj31 {
 const struct pnns_api *api;
 int (*lease)(void *,uint32_t);
 int (*commit)(void *,int32_t);
 int (*finish_barrier)(void *);
 void *owner;
 uint32_t epoch,phase,active,faulted,direction,kind,bytes,entries,sequence;
 uint8_t uuid[16],roots[32],stamp[16],digest[32],previous[32],heads[4][32];
 char root[256],name[256],base[256],path[256];
 uint8_t record[PNNEST_RECORD_BYTES],readback[PNNEST_RECORD_BYTES];
 int32_t writer,reader;
 uint32_t opened,closed,removed,authorization_mask,cleanup_only;
 uint32_t route;
 uint8_t route_roots[32];
};
int pnnj31_bind(struct pnnj31 *,const struct pnns_api *,const char *,const uint8_t[16],
 uint32_t,int (*)(void *,uint32_t),int (*)(void *,int32_t),int (*)(void *),void *);
/* Trusted resident calls this only between transactions with one of its fixed
 * captured roots. Route 0 preserves old bytes; nonzero routes bind the actual
 * host target and the distinct guest source queue domain in every new record. */
int pnnj31_select_route(struct pnnj31 *,uint32_t,const char *);
int pnnj31_begin(struct pnnj31 *,const char *,uint32_t,uint32_t,uint32_t,uint32_t,
 uint32_t,const uint8_t[16]);
/* sequence == 0 performs the same complete pending-chain inspection without
 * creating a new intent. A nonzero sequence creates only after all slots are
 * proven absent. It is a session sequence, not a persistent object ID. */
/* Read the complete exact journal chain and its old destination metadata.
 * This does not compare a current source, create a record, or grant rights. */
int pnnj31_inspect(struct pnnj31 *,const char *,uint32_t,uint32_t);
/* Readonly completed-cleanup inspection. Only a version2 phase4 carrying
 * all three earlier immutable heads admits missing cleaned slots. This does
 * not admit a gap to normal begin, grant source deletion, or write anything. */
int pnnj31_inspect_completed(struct pnnj31 *,const char *,uint32_t,uint32_t);
/* Strict private journal filename from the captured launcher's parent.
 * Complete chain/marker validation returns its embedded leaf and metadata in
 * this context. No arbitrary parent path or source object is admitted. */
int pnnj31_discover(struct pnnj31 *,const char *,uint32_t);
int pnnj31_phase(struct pnnj31 *,uint32_t,const uint8_t[32]);
/* This low-level journal operation does not grant source deletion rights.
 * The native caller must have a NEW explicit user request, a current
 * uninterrupted namespace lease, proven source absence and full target
 * content comparison before adopting for metadata-only cleanup.
 * This writes a new exclusive authorization record and real volume barrier.
 * It never treats an old record, name or hash as current deletion authority.
 * The portable engine's persistent identity contract is separate. */
int pnnj31_adopt(struct pnnj31 *,const uint8_t[32],const uint8_t[16]);
int pnnj31_finish(struct pnnj31 *);
int pnnj31_cancel(struct pnnj31 *);
#endif

/* SPDX-License-Identifier: MIT — isolated synthetic native component only. */
#include "pn_nest_stock31.h"
static struct pnns_context context;
static int lease(void*x,uint32_t e){(void)x;return e!=17;}
int probe_bind(void){return pnns_bind(&context,pnns_cm31_api(),"A:\\documents\\",17,lease,0);}
int probe_request(struct pnns_request*q){return pnns_request(&context,q);}
unsigned probe_size(void){return sizeof(context);}
#include "pn_nest_rel31.h"
static struct pnnest_rel31 source;
int probe_source_bind(void){return pnnest_rel31_bind(&source,pnnest_rel31_cm_api(),"A:\\documents\\nest\\",17,lease,0);}
int probe_source_request(struct pnnest_rel31_request*q){return pnnest_rel31_request(&source,q);}

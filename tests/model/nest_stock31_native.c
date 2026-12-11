/* SPDX-License-Identifier: MIT — isolated synthetic native component only. */
#include "pn_nest_stock31.h"
static struct pnns_context context;
uint32_t pnnest_stock31_bound_volume_bytes(void){return 32768u*2048u;}
static int lease(void*x,uint32_t e){(void)x;return e!=17;}
int probe_bind(void){return pnns_bind(&context,pnns_cm31_api(),"A:\\documents\\",17,lease,0);}
int probe_request(struct pnns_request*q){return pnns_request(&context,q);}
/* A fresh local instance for each isolated preflight fault; never recovery
 * of the normal component instance or a production reset capability. */
int probe_fault_request(struct pnns_request*q){
 struct pnns_context fresh={0};
 int rc=pnns_bind(&fresh,pnns_cm31_api(),"A:\\documents\\",17,lease,0);
 return rc?rc:pnns_request(&fresh,q);
}
unsigned probe_size(void){return sizeof(context);}
#include "pn_nest_rel31.h"
static struct pnnest_rel31 source;
int probe_source_bind(void){return pnnest_rel31_bind(&source,pnnest_rel31_cm_api(),"A:\\documents\\nest\\",17,lease,0);}
int probe_source_request(struct pnnest_rel31_request*q){return pnnest_rel31_request(&source,q);}
uint32_t probe_source_counts[3];
int32_t probe_nested_status;
int32_t probe_nested_first(uint32_t volume,const char*pattern,uint32_t required,uint32_t allowed,void*info){
 int32_t lower=PNNEST_IO;
 probe_nested_status=pnnest_rel31_cm_api()->first(info,pattern,pnnest_rel31_observer.sequence,&lower);
 return pnnest_rel31_first_lower(volume,pattern,required,allowed,info);
}
int probe_source_fault_request(struct pnnest_rel31_request*q){
 struct pnnest_rel31 fresh={0};
 int rc=pnnest_rel31_bind(&fresh,pnnest_rel31_cm_api(),"A:\\documents\\nest\\",17,lease,0);
 if(!rc)rc=pnnest_rel31_request(&fresh,q);
 probe_source_counts[0]=fresh.opened;probe_source_counts[1]=fresh.closed;
 probe_source_counts[2]=fresh.faulted;
 return rc;
}

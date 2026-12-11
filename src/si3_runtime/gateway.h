/* SPDX-License-Identifier: MIT */
#ifndef PN_SI3_GATEWAY_H
#define PN_SI3_GATEWAY_H
#include <stdint.h>
#define PNSG_MAGIC 0x33475350u
#define PNRQ_MAGIC 0x33524e50u
struct pnsg_config { uint32_t magic, table, stack, entry, epoch, sectors; };
struct pnsg_request {
 uint32_t magic,version,op,epoch,lba,count,payload,sequence;
 int32_t status; uint32_t completed;
};
extern volatile struct pnsg_config pnsg_config;
extern volatile struct pnsg_request pnsg_request;
extern unsigned char pnsg_payload[8192];
int pnsg_enter(volatile struct pnsg_request *);
/* Fixed-payload, bounded Nest request exchange. No caller root or pointer is
 * forwarded to the native capsule. Source retention is enforced there. */
int pnsg_nest_exchange(uint32_t operation,void *record,uint32_t bytes);
#endif

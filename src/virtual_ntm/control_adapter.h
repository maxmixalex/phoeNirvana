#ifndef PNVF_CONTROL_ADAPTER_H
#define PNVF_CONTROL_ADAPTER_H
#include "pnva_service.h"
/* A virtual control plane, not a physical SPI/PL351 emulation. */
typedef struct { pnva_service media; uint32_t initialized; } pnvf_service;
int pnvf_init(pnvf_service *,pnv_client *,uint32_t,uint32_t);
int pnvf_handler(pnvf_service *,uint32_t request[5]);
#endif

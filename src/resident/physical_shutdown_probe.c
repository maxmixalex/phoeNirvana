/* Isolated controller-model lifecycle probe. No new sector data is written. */
#include "resident31.h"
#define REQUEST ((struct pnr_request *)0x1153b000u)
#define REPORT ((volatile uint32_t *)0x110e0800u)
static int request(uint32_t operation,uint32_t sequence)
{
    struct pnr_request *r=REQUEST;
    r->magic=PNR_MAGIC;r->version=PNR_VERSION;r->op=operation;r->epoch=83;
    r->lba=0;r->count=operation==PNR_READ?1:0;
    r->payload=r->count?0x11538000u:0;r->sequence=sequence;r->status=-1;r->completed=0;
    REPORT[2]=operation;REPORT[4]=sequence;
    int32_t status=((int32_t(*)(struct pnr_request *))PNR_SERVICE_ENTRY)(r);
    REPORT[3]=(uint32_t)status;
    if(status || r->status || r->completed!=r->count){REPORT[1]=3;return 0;}
    return 1;
}
void pnr_transaction_probe(void)
{
    for(uint32_t i=0;i<16;i++)REPORT[i]=0;
    REPORT[0]=0x34545350u;REPORT[1]=1;
    if(!request(PNR_INIT,1) || !request(PNR_READ,2) || !request(PNR_SYNC,3))return;
    REPORT[5]=((int(*)(void))PNR_IDLE_CHECK)();
#if PNR_RELEASE_IN_SHUTDOWN
    if(!request(PNR_SHUTDOWN,4))return;
    REPORT[6]=0;
#else
    if(!request(PNR_SHUTDOWN,4))return;
    REPORT[6]=(uint32_t)((int32_t(*)(void))PNR_PHYSICAL_RELEASE)();
#endif
    REPORT[7]=((int(*)(void))PNR_IDLE_CHECK)();
    REPORT[1]=REPORT[5]==1 && REPORT[6]==0 && REPORT[7]==1?2:3;
}

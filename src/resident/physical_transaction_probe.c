/* Diagnostic original physical service test; not resident production code. */
#include "resident31.h"
#define REQUEST ((struct pnr_request *)0x1153b000u)
#define PAYLOAD ((uint8_t *)0x11538000u)
#define REPORT ((volatile uint32_t *)0x110e0800u)
#define SERVICE ((struct pnr3_service *)PNR_FORMAT3_ADDRESS)
static int call(uint32_t op,uint32_t sequence)
{
    struct pnr_request *r=REQUEST;
    r->magic=PNR_MAGIC;r->version=PNR_VERSION;r->op=op;r->epoch=83;
    r->lba=(op==PNR_READ || op==PNR_WRITE)?15000u:0;
    r->count=(op==PNR_READ || op==PNR_WRITE)?4u:0;
    r->payload=r->count?(uint32_t)(uintptr_t)PAYLOAD:0;
    r->sequence=sequence;r->status=-1;r->completed=0;
    REPORT[2]=op;REPORT[4]=sequence;
    int32_t result=((int32_t(*)(struct pnr_request *))PNR_SERVICE_ENTRY)(r);
    REPORT[3]=(uint32_t)result;
    if(result || r->status || r->completed!=r->count) {REPORT[1]=3;return 0;}
    return 1;
}
static uint8_t pattern(uint32_t i,uint32_t round)
{ return (uint8_t)(i*37u+71u+round*11u); }
void pnr_transaction_probe(void)
{
    for(uint32_t i=0;i<16;i++)REPORT[i]=0;
    REPORT[0]=0x33545250;REPORT[1]=1;
    uint32_t seq=1;
    if(!call(PNR_INIT,seq++))return;
    uint64_t before=SERVICE->transaction.last_txid;
    REPORT[7]=(uint32_t)before;REPORT[8]=(uint32_t)(before>>32);
#if PNR_FRESH_READ
    if(before!=(uint64_t)PNR_EXPECTED_TXID) {REPORT[1]=3;REPORT[3]=0xff01;return;}
    if(!call(PNR_READ,seq++))return;
    for(uint32_t i=0;i<8192;i++)if(PAYLOAD[i]!=pattern(i,2)) {REPORT[1]=3;REPORT[3]=i;return;}
    REPORT[5]=1;
#else
    for(uint32_t round=0;round<3;round++) {
        for(uint32_t i=0;i<8192;i++)PAYLOAD[i]=pattern(i,round);
        if(!call(PNR_WRITE,seq++))return;
        REPORT[6]++;
        if(SERVICE->transaction.last_txid!=before+round+1u) {REPORT[1]=3;REPORT[3]=0xff02;return;}
        for(uint32_t i=0;i<8192;i++)PAYLOAD[i]=0;
        if(!call(PNR_READ,seq++))return;
        for(uint32_t i=0;i<8192;i++)if(PAYLOAD[i]!=pattern(i,round)) {REPORT[1]=3;REPORT[3]=i;return;}
        REPORT[5]++;
    }
#endif
    if(!call(PNR_SYNC,seq++))return;
    uint64_t after=SERVICE->transaction.last_txid;
    REPORT[9]=(uint32_t)after;REPORT[10]=(uint32_t)(after>>32);
    REPORT[12]=SERVICE->flush.commits;REPORT[13]=SERVICE->cycle.commits;
    REPORT[14]=(uint32_t)SERVICE->file.fd;
    if(!call(PNR_SHUTDOWN,seq++))return;
    REPORT[11]=SERVICE->state;REPORT[1]=2;
}

/* SPDX-License-Identifier: MIT */
#include "../src/nest/pn_nest.h"
#include "../src/nest/pn_nest_capacity.h"
#include <assert.h>
#include <stdio.h>
static uint8_t spc=1;
static uint16_t bps=2048,seen_drive;
static uint32_t available=100,total=8192,calls;
static int32_t native_result;
static int32_t query(uint16_t drive,uint8_t *s,uint16_t *b,uint32_t *a,uint32_t *t){
    calls++;seen_drive=drive;*s=spc;*b=bps;*a=available;*t=total;return native_result;
}
static unsigned cases;
static void expect(uint32_t bytes,uint32_t files,uint32_t dirs,int want){
    uint32_t before=calls;
    int rc=pnnest_capacity_check(query,1,"A:\\documents",8192u*2048u,bytes,files,dirs);
    assert(rc==want);
    if(rc!=PNNEST_INVALID)assert(calls==before+1&&seen_drive==1);
    else assert(calls==before);
    cases++;
}
int main(void){
    expect(1,1,0,PNNEST_OK);
    available=20;expect(1,1,0,PNNEST_OK);
    available=19;expect(1,1,0,PNNEST_NO_SPACE);
    available=20;expect(2048,1,0,PNNEST_OK);expect(2049,1,0,PNNEST_NO_SPACE);
    available=23;expect(0,1,1,PNNEST_OK);available=22;expect(0,1,1,PNNEST_NO_SPACE);
    available=0;expect(0,0,0,PNNEST_OK);expect(0,1,0,PNNEST_NO_SPACE);
    expect(1,0,0,PNNEST_INVALID);expect(0,129,0,PNNEST_INVALID);
    expect(0,0,129,PNNEST_INVALID);expect(0,64,65,PNNEST_INVALID);
    expect(UINT32_MAX,1,0,PNNEST_INVALID);expect(0x80000000u,1,0,PNNEST_INVALID);
    available=8192;expect(0x7fffffffu,1,0,PNNEST_NO_SPACE);
    expect(0,128,0,PNNEST_OK);expect(0,0,128,PNNEST_OK);
    native_result=-1;expect(0,0,0,PNNEST_IO);native_result=1;expect(0,0,0,PNNEST_IO);
    native_result=0;available=8193;expect(0,0,0,PNNEST_CORRUPT);
    available=0;total=0;expect(0,0,0,PNNEST_CORRUPT);
    total=8193;expect(0,0,0,PNNEST_CORRUPT);
    total=8192;
    const uint8_t bad_spc[]={0,3,129,255};
    for(unsigned i=0;i<sizeof(bad_spc);i++){spc=bad_spc[i];expect(0,0,0,PNNEST_CORRUPT);}
    spc=1;const uint16_t bad_bps[]={0,256,513,1023,4097,65535};
    for(unsigned i=0;i<sizeof(bad_bps)/sizeof(*bad_bps);i++){bps=bad_bps[i];expect(0,0,0,PNNEST_CORRUPT);}
    spc=128;bps=4096;total=1;expect(0,0,0,PNNEST_CORRUPT);
    /* Every accepted geometry receives at least 16 clusters and 32 KiB of
     * fixed transaction headroom; exact-boundary admission and rejection. */
    for(uint32_t unit=512;unit<=65536;unit*=2){
        bps=unit<=4096?unit:4096;spc=unit/bps;total=8192u*2048u/unit;
        uint32_t slack=32768u/unit;if(slack<16)slack=16;
        available=slack+8;expect(unit+1,1,1,PNNEST_NO_SPACE);
        available=slack+9;expect(unit+1,1,1,PNNEST_OK);
        available=0;expect(0,0,0,PNNEST_OK);
    }
    spc=1;bps=2048;available=100;total=8192;
    const char *bad_root[]={0,"","A","A:","A:/documents","B:\\documents","/documents","a:\\documents"};
    for(unsigned i=0;i<sizeof(bad_root)/sizeof(*bad_root);i++){
        uint32_t before=calls;
        assert(pnnest_capacity_check(query,1,bad_root[i],8192u*2048u,0,0,0)==PNNEST_INVALID);
        assert(calls==before);cases++;
    }
    const uint32_t bad_bound[]={0,2047,8192u*2048u+1,59009u*2048u,UINT32_MAX};
    for(unsigned i=0;i<sizeof(bad_bound)/sizeof(*bad_bound);i++){
        uint32_t before=calls;
        assert(pnnest_capacity_check(query,1,"A:\\",bad_bound[i],0,0,0)==PNNEST_INVALID);
        assert(calls==before);cases++;
    }
    assert(pnnest_capacity_check(0,1,"A:\\",8192u*2048u,0,0,0)==PNNEST_INVALID);cases++;
    assert(pnnest_capacity_check(query,UINT16_MAX,"A:\\",8192u*2048u,0,0,0)==PNNEST_INVALID);cases++;
    assert(pnnest_capacity_check(query,0,"A:\\",8192u*2048u,0,0,0)==PNNEST_OK&&seen_drive==0);cases++;
    printf("{\"passed\":true,\"cases\":%u,\"native_query_calls\":%u,\"synthetic_only\":true}\n",cases,calls);
    return 0;
}

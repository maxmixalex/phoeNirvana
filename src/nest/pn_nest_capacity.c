/* SPDX-License-Identifier: MIT */
#include "pn_nest_capacity.h"
#include "pn_nest.h"
int pnnest_capacity_check(pnnest_capacity_api *query,uint16_t drive,const char *root,
    uint32_t bound,uint32_t bytes,uint32_t files,uint32_t directories) {
    uint8_t spc=0;uint16_t bps=0;uint32_t available=0,total=0;
    if(!query||drive==UINT16_MAX||!root||root[0]!='A'||root[1]!=':'||root[2]!='\\'||
       !bound||(bound&2047u)||bound>59008u*2048u||bytes>0x7fffffffu||
       files>128u||directories>128u||files+directories>128u||(!files&&bytes))
        return PNNEST_INVALID;
    if(query(drive,&spc,&bps,&available,&total))return PNNEST_IO;
    uint32_t unit=(uint32_t)spc*bps;
    if(!spc||spc>128u||(spc&(spc-1u))||bps<512u||bps>4096u||
       (bps&(bps-1u))||unit>65536u||!total||available>total)
        return PNNEST_CORRUPT;
    uint32_t shift=31u-(uint32_t)__builtin_clz(unit);
    if(total>(bound>>shift))return PNNEST_CORRUPT;
    uint32_t slack=32768u>>shift;
    if(slack<16u)slack=16u;
    uint32_t needed=files||directories?
        (bytes>>shift)+!!(bytes&(unit-1u))+3u*files+4u*directories+slack:0u;
    return needed<=available?PNNEST_OK:PNNEST_NO_SPACE;
}

/* Same bounded decoder and integrity checks, with an explicit CX-only layout.
 * No CM code path, RAM limit or header acceptance is altered by this wrapper. */
#include "pn_cx64_decode.h"
#define pncp_decode pncp_cx64_decode_impl
#include "../../legacy/CM24/source/boot/compressed/pn_compressed.c"
#undef pncp_decode
int pncp_decode(const void *source,uint32_t bytes,void *destination,uint32_t capacity)
{
    uintptr_t address=(uintptr_t)source;
    if(address<PNCP_INPUT_BASE || address>=PNCP_INPUT_END ||
       bytes<PNCP_HEADER_BYTES+18u || bytes>PNCP_INPUT_END-address ||
       bytes>=PNCP_INPUT_END-PNCP_INPUT_BASE)return PNCP_ARGUMENT;
    const unsigned char *p=source;
    if(rd32(p+PNCP_MODEL_OFFSET)!=1u)return PNCP_BOUNDS;
    return pncp_cx64_decode_impl(source,bytes,destination,capacity);
}

#include "pn_compressed.h"
#include "vendor/7zip/LzmaDec.h"
#include "vendor/7zip/Sha256.h"
#include <stddef.h>
#include <stdint.h>
#ifdef PN_STAGE_ENABLED
#include "pn_stage_record.h"
#define STAGE(stage, d0, d1) pn_stage_note(stage, d0, d1)
#else
#define STAGE(stage, d0, d1) ((void)0)
#endif
#ifdef PN_DECODE_ANIMATION
#include "pn_decoder_animation.h"
#include "pn_stage_record.h"
#define PROGRESS(stage,done,total) pnda_progress(stage,done,total)
#else
#define PROGRESS(stage,done,total) ((void)0)
#endif

static CLzmaProb probabilities[PNCP_PROB_BYTES / sizeof(CLzmaProb)];
static unsigned allocated;
static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}
static int equal(const unsigned char *a,const unsigned char *b,unsigned n) {
  unsigned difference=0; while(n--) difference |= *a++ ^ *b++; return difference==0;
}
static void *prob_alloc(ISzAllocPtr unused, size_t bytes) {
  (void)unused;
  if (allocated || bytes != sizeof(probabilities)) return NULL;
  allocated=1; return probabilities;
}
static void prob_free(ISzAllocPtr unused, void *address) {
  (void)unused; if(address==probabilities) allocated=0;
}
static const ISzAlloc allocator={prob_alloc,prob_free};
static void digest(const void *src,uint32_t bytes,unsigned char out[32]) {
  CSha256 state;
  Sha256_Init(&state);
  /* Explicit software implementation; no CPU feature probing or instructions. */
  (void)Sha256_SetFunction(&state,SHA256_ALGO_SW);
#ifdef PN_DECODE_ANIMATION
  for(uint32_t done=0;done<bytes;) {
    uint32_t n=bytes-done;if(n>65536u)n=65536u;
    Sha256_Update(&state,(const Byte *)src+done,n);done+=n;pnda_hash_progress(done,bytes);
  }
#else
  Sha256_Update(&state,(const Byte *)src,bytes);
#endif
  Sha256_Final(&state,out);
}
static void erase(unsigned char *dst,uint32_t bytes) {
  volatile unsigned char *p=dst; while(bytes--) *p++=0;
}
#ifdef PN_DECODE_ANIMATION
static SRes decode_chunks(Byte *dst,SizeT *out_size,const Byte *src,SizeT *in_size,
                          const Byte *properties,ELzmaStatus *status) {
  CLzmaDec decoder;
  const SizeT raw=*out_size,packed=*in_size;
  SizeT consumed=0;
  *out_size=*in_size=0;*status=LZMA_STATUS_NOT_SPECIFIED;
  if(packed<5u)return SZ_ERROR_INPUT_EOF;
  LzmaDec_CONSTRUCT(&decoder)
  SRes rc=LzmaDec_AllocateProbs(&decoder,properties,5,&allocator);
  if(rc!=SZ_OK)return rc;
  decoder.dic=dst;decoder.dicBufSize=raw;LzmaDec_Init(&decoder);
  while(decoder.dicPos<raw) {
    SizeT limit=raw-decoder.dicPos;
    /* Frequent bounded callbacks let the existing owned framebuffer update
     * during slow literal-rich chunks; decoding and final verification stay
     * unchanged, and no task or additional output buffer is introduced. */
    if(limit>65536u)limit=65536u;
    limit+=decoder.dicPos;
    SizeT available=packed-consumed,before=decoder.dicPos;
    rc=LzmaDec_DecodeToDic(&decoder,limit,src+consumed,&available,
                         limit==raw?LZMA_FINISH_END:LZMA_FINISH_ANY,status);
    consumed+=available;
    PROGRESS(PN_STAGE_LZMA,(uint32_t)decoder.dicPos,(uint32_t)raw);
    if(rc!=SZ_OK || *status==LZMA_STATUS_FINISHED_WITH_MARK)break;
    if(*status==LZMA_STATUS_NEEDS_MORE_INPUT ||
       (decoder.dicPos==before && !available)) {rc=SZ_ERROR_INPUT_EOF;break;}
  }
  *out_size=decoder.dicPos;*in_size=consumed;
  LzmaDec_FreeProbs(&decoder,&allocator);
  return rc;
}
#endif

int pncp_decode(const void *source,uint32_t source_bytes,void *destination,uint32_t capacity) {
  const unsigned char *src=(const unsigned char *)source;
  unsigned char *dst=(unsigned char *)destination;
  unsigned char header[PNCP_HEADER_BYTES], hash[32];
  uintptr_t address=(uintptr_t)source;
  uint32_t packed, raw, i, header_crc, model, ram;
  SizeT in_size,out_size;
  ELzmaStatus status=LZMA_STATUS_NOT_SPECIFIED;
  SRes result;
  STAGE(PN_STAGE_DECODE_HEADER, source_bytes, capacity);
  PROGRESS(PN_STAGE_DECODE_HEADER,0,0);
  /* Subtraction checks avoid overflow, and precede every source dereference. */
  if(address<PNCP_INPUT_BASE || address>=PNCP_INPUT_END ||
     source_bytes>PNCP_INPUT_END-address || source_bytes>=PNCP_INPUT_END-PNCP_INPUT_BASE ||
     source_bytes<PNCP_HEADER_BYTES+18u || (uintptr_t)dst!=PNCP_OUTPUT_BASE)
    return PNCP_ARGUMENT;
  for(i=0;i<PNCP_HEADER_BYTES;i++) header[i]=src[i];
  if(!equal(header,(const unsigned char *)"PNCZ",4) ||
     header[4]!=1 || header[5]!=0 || header[6]!=128 || header[7]!=0 || rd32(header+8)!=0)
    return PNCP_HEADER;
  if(rd32(header+124)) return PNCP_HEADER;
  header_crc=rd32(header+104);
  for(i=104;i<108;i++) header[i]=0;
  if(pncp_crc32(header,sizeof(header))!=header_crc) return PNCP_HEADER;
  packed=rd32(header+12); raw=rd32(header+16);
  model=rd32(header+108);
  if(model!=1u && model!=2u) return PNCP_BOUNDS;
  ram=model==1u ? 0x04000000u : 0x02000000u;
  if(packed!=source_bytes-PNCP_HEADER_BYTES || raw==0 || raw>=PNCP_OUTPUT_END-PNCP_OUTPUT_BASE ||
     raw>capacity || rd32(header+20)!=PNCP_OUTPUT_BASE || rd32(header+24)!=0 ||
     rd32(header+28)!=PNCP_DICT_BYTES || rd32(header+112)!=PNCP_OUTPUT_BASE+ram ||
     rd32(header+116)!=PNCP_OUTPUT_BASE || rd32(header+120)!=ram)
    return PNCP_BOUNDS;
  src+=PNCP_HEADER_BYTES;
  if(src[0]!=0x5d || rd32(src+1)!=PNCP_DICT_BYTES || rd32(src+5)!=raw || rd32(src+9)!=0)
    return PNCP_PROPERTIES;
  STAGE(PN_STAGE_PACKED_CRC, packed, 0);
  PROGRESS(PN_STAGE_PACKED_CRC,0,packed);
  if(pncp_crc32(src,packed)!=rd32(header+36)) return PNCP_INPUT_HASH;
  STAGE(PN_STAGE_PACKED_SHA, packed, 0);
  PROGRESS(PN_STAGE_PACKED_SHA,0,packed);
  digest(src,packed,hash);
  if(!equal(hash,header+72,32)) return PNCP_INPUT_HASH;
  in_size=packed-13u; out_size=raw; allocated=0;
  STAGE(PN_STAGE_LZMA, packed, raw);
  PROGRESS(PN_STAGE_LZMA,0,raw);
#ifdef PN_DECODE_ANIMATION
  result=decode_chunks(dst,&out_size,src+13,&in_size,src,&status);
#else
  result=LzmaDecode(dst,&out_size,src+13,&in_size,src,5,LZMA_FINISH_END,&status,&allocator);
#endif
  if(result!=SZ_OK || status!=LZMA_STATUS_FINISHED_WITH_MARK || out_size!=raw || in_size!=packed-13u) {
    erase(dst,raw); return PNCP_DECODE;
  }
  STAGE(PN_STAGE_RAW_CRC, raw, 0);
  PROGRESS(PN_STAGE_RAW_CRC,0,raw);
  if(pncp_crc32(dst,raw)!=rd32(header+32)) { erase(dst,raw); return PNCP_OUTPUT_HASH; }
  STAGE(PN_STAGE_RAW_SHA, raw, 0);
  PROGRESS(PN_STAGE_RAW_SHA,0,raw);
  digest(dst,raw,hash);
  if(!equal(hash,header+40,32)) { erase(dst,raw); return PNCP_OUTPUT_HASH; }
  return PNCP_OK;
}

/* SPDX-License-Identifier: MIT
 * Private bounded SHA-256 shared by Nest engine/native source-retaining copy.
 * Original implementation reused from cm24_file_io.c. */
#ifndef PHOE_NEST_SHA256_H
#define PHOE_NEST_SHA256_H
#include <stdint.h>
struct sha {uint32_t h[8],bytes,used;uint8_t block[64];};
#if defined(PN_NEST_SHA256_SHARED) && !defined(PN_NEST_SHA256_IMPLEMENTATION)
void pnnest_sha256_start(struct sha *);
void pnnest_sha256_update(struct sha *,const uint8_t *,uint32_t);
void pnnest_sha256_finish(struct sha *,uint8_t *);
#define start pnnest_sha256_start
#define update pnnest_sha256_update
#define finish pnnest_sha256_finish
#else
static uint32_t rr(uint32_t x,uint32_t n){return (x>>n)|(x<<(32-n));}
static void transform(struct sha *s,const uint8_t *b) {
    static const uint32_t k[64]={
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64],a=s->h[0],c=s->h[2],d=s->h[3],e=s->h[4];
    uint32_t f=s->h[5],g=s->h[6],h=s->h[7],bb=s->h[1];
    for(uint32_t i=0;i<16;i++)w[i]=((uint32_t)b[4*i]<<24)|((uint32_t)b[4*i+1]<<16)|((uint32_t)b[4*i+2]<<8)|b[4*i+3];
    for(uint32_t i=16;i<64;i++){uint32_t x=w[i-15],y=w[i-2];w[i]=w[i-16]+(rr(x,7)^rr(x,18)^(x>>3))+w[i-7]+(rr(y,17)^rr(y,19)^(y>>10));}
    for(uint32_t i=0;i<64;i++) {
        uint32_t t1=h+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^((~e)&g))+k[i]+w[i];
        uint32_t t2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&bb)^(a&c)^(bb&c));
        h=g;g=f;f=e;e=d+t1;d=c;c=bb;bb=a;a=t1+t2;
    }
    s->h[0]+=a;s->h[1]+=bb;s->h[2]+=c;s->h[3]+=d;
    s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void start(struct sha *s) {
    static const uint32_t initial[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for(uint32_t i=0;i<8;i++)s->h[i]=initial[i];
    s->bytes=s->used=0;
}
static void update(struct sha *s,const uint8_t *b,uint32_t n) {
    s->bytes+=n;
    /* Only a partial block needs the private staging buffer. Complete
     * external blocks can be consumed directly by the byte-safe transform. */
    while(n) {
        if(!s->used&&n>=64u) {
            transform(s,b);b+=64u;n-=64u;
        } else {
            do {s->block[s->used++]=*b++;--n;} while(n&&s->used<64u);
            if(s->used==64u){transform(s,s->block);s->used=0;}
        }
    }
}
static void finish(struct sha *s,uint8_t *out) {
    uint32_t n=s->bytes;uint8_t pad=0x80;update(s,&pad,1);pad=0;
    while(s->used!=56)update(s,&pad,1);
    uint8_t size[8]={0,0,0,(uint8_t)(n>>29),(uint8_t)(n>>21),(uint8_t)(n>>13),(uint8_t)(n>>5),(uint8_t)(n<<3)};
    update(s,size,8);
    for(uint32_t i=0;i<32;i++)out[i]=(uint8_t)(s->h[i/4]>>(24-8*(i%4)));
}

#endif
#endif

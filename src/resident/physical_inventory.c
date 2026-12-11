/* Diagnostic only: original REL directory and file APIs execute on the model
 * ARM.  This arena is outside the resident footprint and is never linked into
 * the production service.  No host callback implements a directory or file.
 */
#include <stdint.h>
#include <stddef.h>
#ifdef PNR_OBSERVE_OUTER_CAPACITY
#include "physical_capacity.h"
#endif

#define LIMIT 512u
#define PATH_MAX 256u
#define END_DIR ((int32_t)0xfffff430u)
struct record {
    char path[PATH_MAX];
    uint32_t bytes, attr;
    uint8_t sha256[32];
    uint32_t read_bytes, state;
};
struct report {
    uint32_t magic, status, entries, directories, files, total_bytes;
    uint32_t error_detail, native_status;
    struct record rows[LIMIT];
};
#define REPORT ((struct report *)0x11100000u)
#define BUFFER ((uint8_t *)0x11130000u)
#define INFO ((uint8_t *)0x11132000u)
#define PATH ((char *)0x11132200u)

static void zero(void *v, uint32_t n) { uint8_t *p=v; while(n--) *p++=0; }
static uint32_t length(const char *s, uint32_t max) {
    uint32_t n=0; while(n<max && s[n]) n++; return n;
}
static uint32_t little(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static int32_t failure(uint32_t detail, int32_t native) {
    REPORT->error_detail=detail; REPORT->native_status=(uint32_t)native;
    REPORT->status=3; return -1;
}

/* FIPS180 SHA-256, streaming state.  This code is only a readback observer. */
struct sha { uint32_t h[8], bytes, used; uint8_t block[64]; };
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
    for(uint32_t i=0;i<16;i++) w[i]=((uint32_t)b[4*i]<<24)|((uint32_t)b[4*i+1]<<16)|((uint32_t)b[4*i+2]<<8)|b[4*i+3];
    for(uint32_t i=16;i<64;i++) {
        uint32_t x=w[i-15],y=w[i-2];
        w[i]=w[i-16]+(rr(x,7)^rr(x,18)^(x>>3))+w[i-7]+(rr(y,17)^rr(y,19)^(y>>10));
    }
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
    for(uint32_t i=0;i<8;i++)s->h[i]=initial[i];s->bytes=s->used=0;
}
static void update(struct sha *s,const uint8_t *b,uint32_t n) {
    s->bytes+=n;
    while(n--) {s->block[s->used++]=*b++;if(s->used==64){transform(s,s->block);s->used=0;}}
}
static void finish(struct sha *s,uint8_t *out) {
    uint32_t n=s->bytes; uint8_t pad=0x80; update(s,&pad,1);pad=0;
    while(s->used!=56)update(s,&pad,1);
    uint8_t size[8]={0,0,0,(uint8_t)(n>>29),(uint8_t)(n>>21),(uint8_t)(n>>13),(uint8_t)(n>>5),(uint8_t)(n<<3)};
    update(s,size,8);
    for(uint32_t i=0;i<32;i++)out[i]=(uint8_t)(s->h[i/4]>>(24-8*(i%4)));
}

static int32_t directory(const char *prefix) {
    uint32_t len=length(prefix,PATH_MAX);
    if(!len || len>PATH_MAX-2)return failure(1,-1);
    for(uint32_t i=0;i<len;i++)PATH[i]=prefix[i];PATH[len]='*';PATH[len+1]=0;
    zero(INFO,0x140);
    int32_t rc=((int32_t(*)(void*,const char*))0x10396a1cu)(INFO,PATH);
    uint32_t opened=rc==0;
    while(rc==0) {
        const char *name=(const char *)(INFO+13);uint32_t n=length(name,256);
        if(!n || n==256 || n+len>=PATH_MAX)return failure(2,rc);
        for(uint32_t i=0;i<n;i++)if(name[i]=='/'||name[i]=='\\')return failure(3,rc);
        if(!(name[0]=='.' && (n==1 || (n==2 && name[1]=='.')))) {
            if(REPORT->entries==LIMIT)return failure(4,rc);
            struct record *r=&REPORT->rows[REPORT->entries++];
            for(uint32_t i=0;i<len;i++)r->path[i]=prefix[i];
            for(uint32_t i=0;i<=n;i++)r->path[len+i]=name[i];
            r->attr=INFO[0x10d];r->bytes=little(INFO+0x120);r->state=1;
        }
        rc=((int32_t(*)(void*))0x10396c88u)(INFO);
    }
    if(opened) {
        int32_t close=((int32_t(*)(void*))0x10396e34u)(INFO);
        if(close)return failure(5,close);
    }
    if(rc!=END_DIR)return failure(6,rc);
    REPORT->directories++;return 0;
}

int32_t pnr_physical_inventory(void) {
    struct report *r=REPORT;zero(r,sizeof(*r));r->magic=0x33564e49u;r->status=1;
#ifdef PNR_OBSERVE_OUTER_CAPACITY
    pnr_capacity_observe(0);
#endif
    if(directory("A:\\"))return -1;
    for(uint32_t i=0;i<r->entries;i++)if(r->rows[i].attr&16) {
        char path[PATH_MAX];uint32_t n=length(r->rows[i].path,PATH_MAX);
        if(n>PATH_MAX-2)return failure(7,-1);
        for(uint32_t j=0;j<n;j++)path[j]=r->rows[i].path[j];path[n]='\\';path[n+1]=0;
        if(directory(path))return -1;r->rows[i].state=2;
    }
    for(uint32_t i=0;i<r->entries;i++) {
        struct record *row=&r->rows[i];if(row->attr&16)continue;
        if(row->bytes>128u*1024u*1024u)return failure(8,-1);
        int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,row->path,0,0x100);
        if(fd<0)return failure(9,fd);
        int32_t size=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,2);
        if(size<0 || (uint32_t)size!=row->bytes)return failure(10,size);
        int32_t rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,0);
        if(rc)return failure(11,rc);
        struct sha sha;start(&sha);
        while(row->read_bytes<row->bytes) {
            uint32_t n=row->bytes-row->read_bytes;if(n>8192)n=8192;
            rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,n);
            if(rc!=(int32_t)n)return failure(12,rc);
            update(&sha,BUFFER,n);row->read_bytes+=n;
        }
        rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,1);
        if(rc)return failure(13,rc);
        rc=((int32_t(*)(int32_t))0x10396164u)(fd);
        if(rc)return failure(14,rc);
        finish(&sha,row->sha256);row->state=2;r->files++;r->total_bytes+=row->read_bytes;
    }
#ifdef PNR_OBSERVE_OUTER_CAPACITY
    pnr_capacity_observe(1);
#endif
    r->status=2;return 0;
}

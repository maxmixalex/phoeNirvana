/* SPDX-License-Identifier: MIT */
#include "pn_guest_64.h"
#include "cm24_file_io.h"
#include <stddef.h>

_Static_assert(sizeof(struct cm24_nuc_stat)==36, "native stat size");
_Static_assert(offsetof(struct cm24_nuc_stat, bytes)==20, "native stat size field");
_Static_assert(offsetof(struct cm24_nuc_stat, mtime)==28, "native stat mtime");

const struct cm24_file_api cm24_native_file_api = {
    (int32_t (*)(const char *,struct cm24_nuc_stat *))PNG_STAT,
    (int32_t (*)(const char *,uint32_t,uint32_t))PNG_OPEN,
    (int32_t (*)(int32_t,void *,uint32_t))PNG_READ,
    (int32_t (*)(int32_t,const void *,uint32_t))PNG_WRITE,
    (int32_t (*)(int32_t))PNG_CLOSE,
    (int32_t (*)(const char *,const char *))PNG_RENAME,
    (int32_t (*)(const char *))PNG_UNLINK,
    (int32_t *(*)(void))PNG_ERRNO_ADDR
};

static void zero(void *v,uint32_t n) {uint8_t *p=v;while(n--)*p++=0;}
static uint32_t length(const char *s) {
    if(!s)return PNSV_PATH_BYTES;
    for(uint32_t n=0;n<PNSV_PATH_BYTES;n++)if(!s[n])return n;
    return PNSV_PATH_BYTES;
}
static int equal(const void *a,const void *b,uint32_t n) {
    const uint8_t *x=a,*y=b;while(n--)if(*x++!=*y++)return 0;return 1;
}
static int component(const char *s,uint32_t n) {
    if(!n||(n==1&&s[0]=='.')||(n==2&&s[0]=='.'&&s[1]=='.'))return 0;
    for(uint32_t k=0;k<n;k++)if((uint8_t)s[k]<32||s[k]==127||s[k]=='/'||
        s[k]=='\\'||s[k]==':')return 0;
    return 1;
}
static int directory_ok(const char *s,uint32_t n) {
    if(!n||n>=PNSV_PATH_BYTES||s[0]!='/')return 0;
    if(n==1)return 1;
    uint32_t start=1;
    for(uint32_t k=1;k<=n;k++)if(k==n||s[k]=='/') {
        if(!component(s+start,k-start))return 0;
        start=k+1;
    }
    return 1;
}
static int path(struct cm24_file_owner *o,const char *name,char *out) {
    uint32_t d=length(o->directory),n=length(name),prefix=d+(d!=1);
    if(!n||n>CM24_CANONICAL_PATH_MAX_BYTES)return PNSV_INVALID;
    if(name[0]=='/') {
        if(n<=prefix||!equal(name,o->directory,d)||(d!=1&&name[d]!='/')||
           !component(name+prefix,n-prefix))return PNSV_INVALID;
        for(uint32_t k=0;k<=n;k++)out[k]=name[k];
    } else {
        if(!component(name,n)||prefix+n>CM24_CANONICAL_PATH_MAX_BYTES)return PNSV_INVALID;
        for(uint32_t k=0;k<d;k++)out[k]=o->directory[k];
        if(d!=1)out[d]='/';
        for(uint32_t k=0;k<=n;k++)out[prefix+k]=name[k];
    }
    return PNSV_OK;
}
static int ready(struct cm24_file_owner *o) {
    return o&&o->api&&o->durable_sync&&!o->faulted;
}
static int error_number(struct cm24_file_owner *o,int32_t status) {
    int32_t *p=o->api->errno_addr();
    o->last_native_status=status;o->last_errno=p?*p:0;
    return o->last_errno;
}
static int fail(struct cm24_file_owner *o,int32_t status) {
    error_number(o,status);o->faulted=1;return PNSV_IO;
}
static int metadata(struct cm24_file_owner *o,const char *p,struct cm24_nuc_stat *s) {
    zero(s,sizeof(*s));int32_t rc=o->api->stat(p,s);
    if(rc) {
        if(rc==-1&&error_number(o,rc)==2)return PNSV_ABSENT;
        return fail(o,rc);
    }
    /* No directory, device, or unrecognized type is a file fingerprint. */
    if((s->mode&0xf000u)!=0x8000u)return fail(o,0);
    return PNSV_OK;
}
static int stable(const struct cm24_nuc_stat *a,const struct cm24_nuc_stat *b) {
    return a->dev==b->dev&&a->ino==b->ino&&a->mode==b->mode&&
        a->bytes==b->bytes&&a->mtime==b->mtime&&a->ctime==b->ctime;
}
static int close_owned(struct cm24_file_owner *o,int32_t fd) {
    int32_t rc=o->api->close(fd);
    if(rc)return fail(o,rc); /* A failed close leaves ownership uncertain. */
    o->closed++;o->open_descriptors--;return PNSV_OK;
}

/* Streaming SHA-256 extracted from src/resident/physical_inventory.c.
 * This bounded file ABI has a 32-bit byte length; padding uses its full 35-bit
 * bit length. The schedule is 256B, and the streaming buffer below is 512B. */
struct sha {uint32_t h[8],bytes,used;uint8_t block[64];};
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
    while(n--){s->block[s->used++]=*b++;if(s->used==64){transform(s,s->block);s->used=0;}}
}
static void finish(struct sha *s,uint8_t *out) {
    uint32_t n=s->bytes;uint8_t pad=0x80;update(s,&pad,1);pad=0;
    while(s->used!=56)update(s,&pad,1);
    uint8_t size[8]={0,0,0,(uint8_t)(n>>29),(uint8_t)(n>>21),(uint8_t)(n>>13),(uint8_t)(n>>5),(uint8_t)(n<<3)};
    update(s,size,8);
    for(uint32_t i=0;i<32;i++)out[i]=(uint8_t)(s->h[i/4]>>(24-8*(i%4)));
}

static int read_file(struct cm24_file_owner *o,const char *p,
                     struct pnsv_fingerprint *fp,uint8_t *data,uint32_t exact) {
    struct cm24_nuc_stat before,after;uint8_t buf[512];struct sha sha;
    int rc=metadata(o,p,&before);if(rc)return rc;
    if(data&&before.bytes!=exact)return PNSV_CORRUPT;
    int32_t fd=o->api->open(p,0x01u,0); /* Native O_RDONLY, not newlib flags. */
    if(fd<0)return fail(o,fd); /* stat already saw this file: even ENOENT is IO. */
    o->opened++;o->open_descriptors++;uint32_t done=0;start(&sha);
    while(done<before.bytes) {
        uint32_t n=before.bytes-done;if(n>sizeof(buf))n=sizeof(buf);
        int32_t got=o->api->read(fd,buf,n);
        if(got!=(int32_t)n){rc=fail(o,got);break;}
        if(data)for(uint32_t k=0;k<n;k++)data[done+k]=buf[k];
        else update(&sha,buf,n);
        done+=n;
    }
    if(!rc) {int32_t got=o->api->read(fd,buf,1);if(got)rc=fail(o,got);}
    int close_rc=close_owned(o,fd);if(close_rc)return close_rc;
    if(rc)return rc;
    rc=metadata(o,p,&after);
    if(rc||!stable(&before,&after))return fail(o,rc);
    if(fp){fp->bytes=before.bytes;finish(&sha,fp->sha256);}
    return PNSV_OK;
}
static int fingerprint(void *owner,const char *name,struct pnsv_fingerprint *out) {
    struct cm24_file_owner *o=owner;char p[PNSV_PATH_BYTES];
    if(!ready(o))return PNSV_IO;
    if(!out||path(o,name,p))return PNSV_INVALID;
    return read_file(o,p,out,0,0);
}
int cm24_file_observe(struct cm24_file_owner *o,const char *name,struct pnsv_fingerprint *out){
    return fingerprint(o,name,out);
}
static int read_intent(void *owner,const char *name,void *data,uint32_t bytes) {
    struct cm24_file_owner *o=owner;char p[PNSV_PATH_BYTES];
    if(!ready(o))return PNSV_IO;
    if(!data||bytes!=PNSV_INTENT_BYTES||path(o,name,p))return PNSV_INVALID;
    return read_file(o,p,0,data,bytes);
}
static int create_intent(void *owner,const char *name,const void *data,uint32_t bytes) {
    struct cm24_file_owner *o=owner;char p[PNSV_PATH_BYTES];
    if(!ready(o))return PNSV_IO;
    if(!data||bytes!=PNSV_INTENT_BYTES||path(o,name,p))return PNSV_INVALID;
    int32_t fd=o->api->open(p,0x32u,0600u); /* WRONLY|CREAT|EXCL; no TRUNC. */
    if(fd<0) {
        if(fd==-1&&error_number(o,fd)==17)return PNSV_BUSY;
        return fail(o,fd);
    }
    o->opened++;o->open_descriptors++;
    int32_t written=o->api->write(fd,data,bytes);
    int rc=written==(int32_t)bytes?PNSV_OK:fail(o,written);
    int close_rc=close_owned(o,fd);if(close_rc)return close_rc;
    if(rc)return rc; /* A partial/uncertain intent is preserved, never unlinked. */
    uint8_t verify[PNSV_INTENT_BYTES];
    rc=read_file(o,p,0,verify,sizeof(verify));
    if(rc||!equal(data,verify,bytes))return fail(o,rc);
    return PNSV_OK;
}
static int rename_file(void *owner,const char *old_name,const char *new_name) {
    struct cm24_file_owner *o=owner;char a[PNSV_PATH_BYTES],b[PNSV_PATH_BYTES];
    if(!ready(o))return PNSV_IO;
    if(path(o,old_name,a)||path(o,new_name,b))return PNSV_INVALID;
    /* CM24 native rename rejects an existing destination. The caller's actual
     * namespace exclusion is still essential for identity checks around it. */
    int32_t rc=o->api->rename(a,b);return rc?fail(o,rc):PNSV_OK;
}
static int remove_file(void *owner,const char *name) {
    struct cm24_file_owner *o=owner;char p[PNSV_PATH_BYTES];
    if(!ready(o))return PNSV_IO;
    if(path(o,name,p))return PNSV_INVALID;
    int32_t rc=o->api->unlink(p);return rc?fail(o,rc):PNSV_OK;
}
static int sync_files(void *owner) {
    struct cm24_file_owner *o=owner;if(!ready(o))return PNSV_IO;
    int rc=o->durable_sync(o->sync_owner);
    if(rc){o->last_native_status=rc;o->faulted=1;return PNSV_IO;}
    return PNSV_OK;
}
const struct pnsv_io cm24_file_io={fingerprint,read_intent,create_intent,rename_file,remove_file,sync_files};

int cm24_file_owner_init(struct cm24_file_owner *o,const struct cm24_file_api *a,
                         const char *d,int (*sync)(void *),void *sync_owner) {
    uint32_t n=length(d);
    if(!o||!a||!a->stat||!a->open||!a->read||!a->write||!a->close||
       !a->rename||!a->unlink||!a->errno_addr||!sync||!directory_ok(d,n))return PNSV_INVALID;
    zero(o,sizeof(*o));o->api=a;o->durable_sync=sync;o->sync_owner=sync_owner;
    for(uint32_t k=0;k<=n;k++)o->directory[k]=d[k];
    return PNSV_OK;
}

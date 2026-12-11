#include "pnvb_block.h"

static pnvb_device *bound;
static int valid(pnvb_device *d) { return d && d->transfer && !d->poisoned; }
static int buffer_ok(pnvb_device *d, const void *p, uint32_t n) {
    uintptr_t a=(uintptr_t)p;
    return a>=d->buffer_lo && a<=d->buffer_hi && n<=d->buffer_hi-a;
}
static int extent_ok(pnvb_device *d, uint32_t lba, uint32_t n) {
    return n && lba<d->sectors && n<=d->sectors-lba;
}
static int invoke(pnvb_device *d, uint32_t op, uint32_t lba, void *p, uint32_t n) {
    if(!valid(d)) return PNVB_NO_DISK;
    if(d->transfer(d->opaque,op,lba,p,n)) {
        d->poisoned=1;
        return PNVB_IO_ERROR;
    }
    if(op==PNVB_READ)d->reads+=n;
    else if(op==PNVB_WRITE)d->writes+=n;
    else if(op==PNVB_SYNC)d->syncs++;
    else if(op==PNVB_STATUS)d->statuses++;
    return PNVB_OK;
}
int pnvb_init(pnvb_device *d,pnvb_transfer transfer,void *opaque,uint32_t sectors,
              uint32_t lo,uint32_t hi) {
    if(!d)return PNVB_BAD_ARGUMENT;
    /* A failed reinitialization must not leave the previous backend live. */
    d->poisoned=1;d->transfer=0;
    if(!transfer || !sectors || sectors>0x100000u || !lo || hi<=lo)
        return PNVB_BAD_ARGUMENT;
    d->transfer=transfer;d->opaque=opaque;d->sectors=sectors;
    d->buffer_lo=lo;d->buffer_hi=hi;d->poisoned=0;
    d->reads=d->writes=d->syncs=d->statuses=d->discarded_sectors=0;
    return PNVB_OK;
}
int pnvb_bind(pnvb_device *d) {
    if(!valid(d)){bound=0;return PNVB_BAD_ARGUMENT;}
    bound=d;return PNVB_OK;
}
int pnvb_sync(pnvb_device *d) { return invoke(d,PNVB_SYNC,0,0,0); }
uint32_t pnvb_device_bytes(void) { return sizeof(pnvb_device); }
int pnvb_fx_status(uint16_t h) {
    if(h || !valid(bound))return PNVB_NO_DISK;
    return invoke(bound,PNVB_STATUS,0,0,0);
}
int pnvb_fx_open(uint16_t h,const void *name,const void *init) {
    (void)name;(void)init;
    return pnvb_fx_status(h);
}
int pnvb_fx_close(uint16_t h) {
    if(h || !valid(bound))return PNVB_NO_DISK;
    return pnvb_sync(bound);
}
int pnvb_fx_io(uint16_t h,uint32_t lba,void *p,uint16_t n,uint32_t read) {
    pnvb_device *d=bound;
    if(h || !valid(d))return PNVB_NO_DISK;
    if(read>1 || !extent_ok(d,lba,n) || !buffer_ok(d,p,(uint32_t)n*PNVB_SECTOR_BYTES))
        return PNVB_BAD_ARGUMENT;
    while(n) {
        uint32_t k=n>PNVB_MAX_TRANSFER_SECTORS?PNVB_MAX_TRANSFER_SECTORS:n;
        int r=invoke(d,read?PNVB_READ:PNVB_WRITE,lba,p,k);
        if(r)return r;
        p=(uint8_t *)p+k*PNVB_SECTOR_BYTES;lba+=k;n=(uint16_t)(n-k);
    }
    return PNVB_OK;
}
int pnvb_fx_ioctl(uint16_t h,uint16_t op,void *p) {
    pnvb_device *d=bound;
    if(h || !valid(d))return PNVB_NO_DISK;
    if(op==0) {
        uint32_t *g=p;
        if(!buffer_ok(d,p,24) || ((uintptr_t)p&3))return PNVB_BAD_ARGUMENT;
        g[0]=d->sectors;g[1]=PNVB_SECTOR_BYTES;g[2]=64;g[3]=4;
        g[4]=(d->sectors+255u)>>8;g[5]=2;
        return PNVB_OK;
    }
    if(op==0x5101)return pnvb_fx_status(h);
    if(op==0x5103)return pnvb_sync(d);
    if(op==0x5102) {
        uint32_t *range=p;
        if(!buffer_ok(d,p,8) || ((uintptr_t)p&3) ||
           !extent_ok(d,range[0],range[1]))return PNVB_BAD_ARGUMENT;
        d->discarded_sectors+=range[1];return PNVB_OK;
    }
    return PNVB_BAD_ARGUMENT;
}

#if defined(__arm__)
/* Preserve 8-byte stack alignment and the existing r0-r2/r3 callback ABI.
 * The original wrapper stores its return status at [fp-12]. Keep fp and
 * callee-saved registers unchanged, and return to its original epilogue. */
__attribute__((naked)) void pnvb_rel_flush_bridge(void) {
    __asm__ volatile("push {r4, lr}\n"
                     "blx r3\n"
                     "str r0, [fp, #-12]\n"
                     "pop {r4, pc}\n");
}
#endif

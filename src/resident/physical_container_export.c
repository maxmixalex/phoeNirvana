/* Diagnostic only: one original REL file, complete read/EOF/close, no writes.
 * Reuse the already verified streaming SHA implementation; its directory
 * routine is not called. This file is never linked into a production runtime. */
#define pnr_physical_inventory pnr_unused_inventory
#include "physical_inventory.c"
#undef pnr_physical_inventory

#define EXPORT ((uint32_t *)0x11140000u)
#define EXPORT_LIMIT (0x11e00000u-0x11140000u)
#define CAPTURE_BYTES 16799744u
#define SECTOR 2048u
#define HEADER_BYTES 128u

int32_t pnr_physical_inventory(void) {
    uint32_t *h=EXPORT;uint8_t *out=(uint8_t *)EXPORT;
    zero(h,EXPORT_LIMIT);h[0]=0x31584550u;h[1]=2;h[2]=1;
    h[3]=CAPTURE_BYTES;h[7]=HEADER_BYTES;h[24]=1;h[25]=EXPORT_LIMIT;
    h[16]=h[17]=h[18]=h[19]=h[20]=0xffffffffu;h[21]=1;
    int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)
        (0,"A:\\phoe-os.pnsc",0,0x100);
    h[16]=(uint32_t)fd;
    if(fd<0){h[2]=3;h[6]=(uint32_t)fd;return -1;}
    h[24]=2;
    int32_t rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,2);
    h[17]=(uint32_t)rc;if(rc!=(int32_t)CAPTURE_BYTES)goto failed;
    h[24]=3;
    rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,0);
    h[18]=(uint32_t)rc;if(rc)goto failed;
    h[24]=4;
    struct sha hash;start(&hash);
    while(h[4]<CAPTURE_BYTES) {
        uint32_t n=CAPTURE_BYTES-h[4];if(n>8192)n=8192;
        h[23]++;rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,n);
        if(rc!=(int32_t)n)goto failed;
        update(&hash,BUFFER,n);
        for(uint32_t at=0;at<n;at+=SECTOR) {
            uint32_t allzero=1,allff=1;
            for(uint32_t j=0;j<SECTOR;j++) {
                if(BUFFER[at+j])allzero=0;
                if(BUFFER[at+j]!=255u)allff=0;
            }
            uint32_t kind=allzero?0u:allff?1u:2u,bytes=kind==2u?SECTOR:0u;
            if(h[7]>EXPORT_LIMIT-8u-bytes){h[24]=5;rc=-2;goto failed;}
            uint32_t *record=(uint32_t *)(out+h[7]);record[0]=h[5];record[1]=kind;
            h[7]+=8;
            for(uint32_t j=0;j<bytes;j++)out[h[7]+j]=BUFFER[at+j];
            h[7]+=bytes;h[5]++;
        }
        h[4]+=n;
    }
    h[24]=6;h[23]++;rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,1);
    h[19]=(uint32_t)rc;if(rc)goto failed;
    h[24]=7;h[22]++;rc=((int32_t(*)(int32_t))0x10396164u)(fd);fd=-1;
    h[20]=(uint32_t)rc;if(rc)goto failed;
    finish(&hash,out+32);h[24]=0;h[2]=2;return 0;
failed:
    h[6]=(uint32_t)rc;
    if(fd>=0) {
        h[22]++;int32_t close=((int32_t(*)(int32_t))0x10396164u)(fd);h[20]=(uint32_t)close;
        if(!h[6])h[6]=(uint32_t)close;
    }
    h[2]=3;return -1;
}

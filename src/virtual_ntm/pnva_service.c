/* Copyright 2026 phoeNirvana contributors. SPDX-License-Identifier: MIT
 * Pure legacy codecs derived from recovered legacy_nand.c; physical access
 * code is not included. FFX-specific syndrome rules below match the final
 * CM24 helper1153366c, independently checked against original3.1 ARM. */
#include "pnva_service.h"
#define PAGE 2048u
#define SPARE 64u
#define BLOCK 0x20000u
#define CAPACITY 0x08000000u
#define FILESYSTEM 0x00400000u
#define ERROR (-1)
static void copy_bytes(void *out,const void *in,uint32_t n) {
 uint8_t *d=out;const uint8_t *s=in;while(n--)*d++=*s++;
}
static void fill_bytes(void *out,uint8_t v,uint32_t n) {
 uint8_t *d=out;while(n--)*d++=v;
}
static uint16_t u16(const uint8_t *p) {return p[0]|(uint16_t)p[1]<<8;}
static uint32_t u32(const uint8_t *p) {return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static void put16(uint8_t *p,uint16_t v) {p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void put32(uint8_t *p,uint32_t v) {for(uint32_t i=0;i<4;i++)p[i]=(uint8_t)(v>>(8*i));}
static void *pointer(const uint8_t *p) {return(void *)(uintptr_t)u32(p);}
static int valid(const pnva_service *s,const void *p,uint32_t n) {
 uintptr_t a=(uintptr_t)p;
 return a>=s->guest_begin&&a<=s->guest_end&&n<=s->guest_end-a;
}
static int outside_guest(uintptr_t a,uint32_t n,uint32_t lo,uint32_t hi) {
 /* A wrapped extent or guest alias of either trusted context is invalid. */
 if(a>UINTPTR_MAX-n)return 0;
 return a+n<=lo || a>=hi;
}
static int fail(pnva_service *s,int why) {s->last_error=why;return ERROR;}
static int read_bytes(pnva_service *s,uint32_t a,uint32_t col,void *p,uint32_t n) {
 int r=pnv_read(s->client,a>>11,col,p,n);if(r)return fail(s,r);return 0;
}
static int program_bytes(pnva_service *s,uint32_t a,uint32_t col,const void *p,uint32_t n) {
 if(a<FILESYSTEM||a>=CAPACITY||(a&(PAGE-1)))return fail(s,PNV_INVALID);
 int r=pnv_program(s->client,a>>11,col,p,n);if(r)return fail(s,r);return 0;
}
static uint32_t parity8(uint32_t value) {
    value^=value>>4;value^=value>>2;value^=value>>1;return value&1;
}
static uint32_t ecc(const uint8_t *data,uint32_t size,uint32_t axes) {
    /* Paired address parities, factored into byte address and bit address.
     * Boot partitions use one 512-byte code; legacy FlashFX uses two 256-byte
     * codes per sector. Neither depends on an emulated controller ECC result. */
    uint32_t rows=0,columns=0;
    for (uint32_t i=0;i<size;i++) {
        uint32_t value=data[i];columns^=value;
        if (parity8(value)) rows^=i;
    }
    uint32_t acc=(rows<<3)|parity8(columns&0xaa)|(parity8(columns&0xcc)<<1)|(parity8(columns&0xf0)<<2);
    uint32_t total=parity8(columns),code=0xffffff;
    for (uint32_t axis=0;axis<axes;axis++) {
        uint32_t high=(acc>>axis)&1,low=high^total;
        code^=low<<(axis*2);code^=high<<(axis*2+1);
    }
    return code;
}
uint32_t pnva_ecc512(const uint8_t *data) { return ecc(data,512,12); }
uint32_t pnva_ecc256(const uint8_t *data) { return ecc(data,256,11); }
static uint32_t stored_ecc(const uint8_t *p) {
    uint32_t packed=p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16;
    return ((packed<<6)|(packed>>18))&0xffffffu;
}
static void write_ecc(uint8_t *p,uint32_t code) {
    uint32_t packed=((code>>6)|(code<<18))&0xffffffu;
    p[0]=(uint8_t)packed;p[1]=(uint8_t)(packed>>8);p[2]=(uint8_t)(packed>>16);
}
static int correct_ecc(uint8_t *data,const uint8_t *stored,uint32_t size,uint32_t axes) {
    uint32_t diff=ecc(data,size,axes)^stored_ecc(stored);
    if (!diff || (diff&(diff-1))==0) return 0;
    uint32_t mask=(1u<<(axes*2))-1,paired=0x555555u&mask;
    if ((diff&~mask) || ((diff^(diff>>1))&paired)!=paired) return ERROR;
    uint32_t bit=0;
    for (uint32_t axis=0;axis<axes;axis++) bit|=((diff>>(axis*2+1))&1)<<axis;
    data[bit>>3]^=(uint8_t)(1u<<(bit&7));return 0;
}
static int marked(uint8_t value) {
    uint32_t diff=value^0x0fu;return !diff || (diff&(diff-1))==0;
}
static int check_ecc(uint8_t *page,const uint8_t *spare) {
    for (uint32_t sector=0;sector<4;sector++) {
        uint8_t *data=page+sector*512;const uint8_t *oob=spare+sector*16;
        if (marked(oob[7])) {
            if (correct_ecc(data,oob+2,256,11)||correct_ecc(data+256,oob+8,256,11)) return ERROR;
        } else if (correct_ecc(data,oob+8,512,12)) return ERROR;
    }
    return 0;
}
int pnva_check_generic(uint8_t *page) {
    return page ? check_ecc(page,page+PAGE) : ERROR;
}
static void tags_from_spare(uint8_t *tag,const uint8_t *spare,uint32_t size) {
    /* Keep the existing Samsung legacy FlashFX metadata placement. */
    for (uint32_t i=0;i<size;i++) tag[i]=spare[(i>>2)*16+12+(i&3)];
}
static void tags_to_spare(uint8_t *spare,const uint8_t *tag,uint32_t size) {
    for (uint32_t i=0;i<size;i++) spare[(i>>2)*16+12+(i&3)]=tag[i];
}

static int correct_ffx(uint8_t *data,const uint8_t *stored) {
 uint32_t diff=pnva_ecc256(data)^stored_ecc(stored);
 if(!diff||(diff&(diff-1))==0)return 0;
 /* Only the11 parity pairs are relevant: stored ECC byte2 bits0..1 are
  * unused. This is the frozen FFX helper's rule, not the generic512 rule. */
 if(((diff^(diff>>1))&0x155555u)!=0x155555u)return ERROR;
 uint32_t bit=0;
 for(uint32_t axis=0;axis<11;axis++)bit|=((diff>>(axis*2+1))&1u)<<axis;
 data[bit>>3]^=(uint8_t)(1u<<(bit&7));return 0;
}
int pnva_check_ffx(uint8_t page[2112]) {
 if(!page)return ERROR;
 for(uint32_t sector=0;sector<4;sector++)
  if(correct_ffx(page+sector*512,page+PAGE+sector*16+2)||
     correct_ffx(page+sector*512+256,page+PAGE+sector*16+8))return ERROR;
 return 0;
}
int pnva_init(pnva_service *s,pnv_client *c,uint32_t lo,uint32_t hi) {
 if(!s)return ERROR;
 /* Reject aliasing without modifying either object: clearing an aliased
  * service could otherwise clear the client's closed flag or transport. */
 if((uintptr_t)s>UINTPTR_MAX-sizeof *s||
    (c&&((uintptr_t)c>UINTPTR_MAX-sizeof *c||
    !outside_guest((uintptr_t)s,sizeof *s,(uintptr_t)c,(uintptr_t)c+sizeof *c))))return ERROR;
 /* Initializers receive valid, writable trusted objects, never guest pointers.
  * A failed rebind removes the old capability before any later handler call. */
 s->client=0;s->busy=0;s->last_error=PNV_INVALID;s->guest_begin=0;s->guest_end=0;
 if(!c||lo>=hi||
    !outside_guest((uintptr_t)s,sizeof *s,lo,hi)||
    !outside_guest((uintptr_t)c,sizeof *c,lo,hi))return ERROR;
 if(c->closed||c->pages!=65536u)return ERROR;
 s->client=c;s->guest_begin=lo;s->guest_end=hi;s->last_error=0;return 0;
}
int pnva_status(pnva_service *s) {
 if(!s||!s->client||s->busy)return ERROR;
 s->busy=1;int r=pnv_status(s->client);s->busy=0;s->last_error=r;return r?ERROR:0;
}
int pnva_sync(pnva_service *s) {
 if(!s||!s->client||s->busy)return ERROR;
 s->busy=1;int r=pnv_sync(s->client);s->busy=0;s->last_error=r;return r?ERROR:0;
}
static int page_io(pnva_service *s,uint32_t address,uint8_t *main,uint8_t *tags,
 uint32_t tag_size,uint16_t *count,int writing,int raw,int ffx) {
 uint32_t target=*count;*count=0;
 if(!target||tag_size>16||(address&(PAGE-1))||address>=CAPACITY||
    target>(CAPACITY-address)/PAGE||
    (main&&!valid(s,main,target*PAGE))||
    (tags&&!valid(s,tags,target*(raw?SPARE:tag_size))))return fail(s,PNV_INVALID);
 if(writing&&address<FILESYSTEM)return fail(s,PNV_INVALID);
 uint8_t page[PAGE+SPARE];
 for(uint32_t i=0;i<target;i++,address+=PAGE) {
  if(writing) {
   fill_bytes(page,255,sizeof page);
   if(main)copy_bytes(page,main,PAGE);
   if(tags)tags_to_spare(page+PAGE,tags,tag_size);
   for(uint32_t sector=0;sector<4;sector++) {
    uint8_t *data=page+sector*512,*oob=page+PAGE+sector*16;
    if(ffx) {write_ecc(oob+2,pnva_ecc256(data));write_ecc(oob+8,pnva_ecc256(data+256));oob[7]=15;}
    else write_ecc(oob+8,pnva_ecc512(data));
   }
   if(program_bytes(s,address,0,page,sizeof page))return ERROR;
  } else {
   if(read_bytes(s,address,0,page,sizeof page))return ERROR;
   if(!raw&&main&&(ffx?pnva_check_ffx(page):check_ecc(page,page+PAGE)))return fail(s,PNV_MEDIA_FAILURE);
   if(main)copy_bytes(main,page,PAGE);
   if(tags) {if(raw)copy_bytes(tags,page+PAGE,SPARE);else tags_from_spare(tags,page+PAGE,tag_size);}
  }
  if(main)main+=PAGE;
  if(tags)tags+=raw?SPARE:tag_size;
  *count=(uint16_t)(i+1);
 }
 return 0;
}
static int spare_io(pnva_service *s,uint32_t address,uint8_t *data,uint32_t stride,
 uint16_t *count,int writing,int tagged) {
 uint32_t target=*count;*count=0;
 if(!target||!data||(tagged&&stride>16)||(address&(PAGE-1))||address>=CAPACITY||
    target>(CAPACITY-address)/PAGE||!valid(s,data,target*(tagged?stride:SPARE)))return fail(s,PNV_INVALID);
 if(writing&&address<FILESYSTEM)return fail(s,PNV_INVALID);
 uint8_t spare[SPARE];
 for(uint32_t i=0;i<target;i++,address+=PAGE) {
  if(writing) {
   if(tagged){fill_bytes(spare,255,SPARE);tags_to_spare(spare,data,stride);spare[7]=15;}
   else copy_bytes(spare,data,SPARE);
   if(program_bytes(s,address,PAGE,spare,SPARE))return ERROR;
  } else {
   if(read_bytes(s,address,PAGE,spare,SPARE))return ERROR;
   if(tagged)tags_from_spare(data,spare,stride);else copy_bytes(data,spare,SPARE);
  }
  data+=tagged?stride:SPARE;*count=(uint16_t)(i+1);
 }
 return 0;
}
static int bad_block(pnva_service *s,uint32_t address,uint32_t *bad) {
 if(address>=CAPACITY)return fail(s,PNV_INVALID);
 address&=~(BLOCK-1);*bad=0;
 const uint32_t offsets[3]={0,PAGE,BLOCK-PAGE};
 for(uint32_t i=0;i<3;i++) {
  uint8_t mark;
  if(read_bytes(s,address+offsets[i],PAGE,&mark,1))return ERROR;
  if(mark!=255){*bad=1;return 0;}
 }
 return 0;
}
static void geometry(void *out) {
 static const char name[]="PNV virtual legacy NAND";
 uint32_t values[11]={0xa1ec,8,4,11,64,64,1024,1004,1,16,(uint32_t)(uintptr_t)name};
 copy_bytes(out,values,sizeof values);
}
int pnva_handler(pnva_service *s,uint32_t request[5]) {
 if(!s||!s->client||s->busy||((uintptr_t)request&3u)||!valid(s,request,20))return ERROR;
 s->busy=1;s->last_error=0;
 uint32_t code=request[0];uint8_t *a=(uint8_t *)(uintptr_t)request[4];
 int result=ERROR;
 if(code==0x3e8&&valid(s,a,44)){geometry(a);result=0;}
 else if((code==0x3e9||code==0x3ea||code==0x3f0)&&valid(s,a,26)) {
  uint16_t count=u16(a+24);
  result=page_io(s,u32(a+16),pointer(a+4),pointer(a+(code==0x3f0?12:8)),
   code==0x3f0?0:u32(a+20),&count,code==0x3ea,code==0x3f0,u32(a)==0x20464658);
  put16(a+24,count);
 } else if((code==0x3eb||code==0x3ec||code==0x3f1||code==0x3f2)&&valid(s,a,24)) {
  int tagged=code==0x3f1||code==0x3f2;uint16_t count=u16(a+22);
  result=spare_io(s,u32(a+4),pointer(a+(tagged?16:8)),tagged?a[20]:SPARE,&count,
   code==0x3ec||code==0x3f2,tagged);put16(a+22,count);
 } else if((code==0x3ed||code==0x3ee)&&valid(s,a,12)) {
  uint32_t address=u32(a+4),count=code==0x3ed?1:u32(a+8);
  if(count&&count<=1024&&address>=FILESYSTEM&&address<CAPACITY&&
     !(address&(BLOCK-1))&&count<=(CAPACITY-address)/BLOCK) {
   result=0;
   for(uint32_t i=0;i<count;i++) {int r=pnv_erase(s->client,(address+i*BLOCK)>>11);if(r){result=fail(s,r);break;}}
  }
 } else if(code==0x3ef&&valid(s,a,8)) {
  uint32_t bad;result=bad_block(s,u32(a+4),&bad);if(!result)request[3]=bad;
 } else if(code==0x3f3&&valid(s,a,12)) {
  uint8_t spare[SPARE];uint32_t address=u32(a+4)&~(PAGE-1);
  if(address<CAPACITY) {result=read_bytes(s,address,PAGE,spare,SPARE);if(!result)put32(a+8,spare[7]==255?4:2);}
 }
 /* 1/7/64/82/3f4/3f5 controls have insufficient recovered semantic evidence.
  * Do not infer persistence or lock semantics from the old no-op success.
  * 3f6 full-device bad scan is intentionally outside this bounded adapter. */
 if(result&&s->last_error==0)s->last_error=PNV_INVALID;
 request[2]=(uint32_t)result;s->busy=0;return result;
}

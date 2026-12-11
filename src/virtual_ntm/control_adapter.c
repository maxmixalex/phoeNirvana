#include "control_adapter.h"
static int outside(uintptr_t p,uint32_t n,uint32_t lo,uint32_t hi) {
 return p<=UINT32_MAX-n && (p+n<=lo||p>=hi);
}
int pnvf_init(pnvf_service *s,pnv_client *c,uint32_t lo,uint32_t hi) {
 if(!s)return -1;
 /* An aliased object is an invalid construction, not a valid rebind.
  * Reject it without corrupting either object's state. */
 if((uintptr_t)s>UINT32_MAX-sizeof *s||
    (c&&((uintptr_t)c>UINT32_MAX-sizeof *c||
    !outside((uintptr_t)s,sizeof *s,(uintptr_t)c,(uintptr_t)c+sizeof *c))))return -1;
 /* s and c are valid trusted objects supplied by the integration owner.
  * Clear the entire previous binding even when a reinitialization fails. */
 s->initialized=0;s->media.client=0;s->media.guest_begin=0;s->media.guest_end=0;
 s->media.busy=0;s->media.last_error=PNV_INVALID;
 if(!c||lo>=hi||!outside((uintptr_t)s,sizeof *s,lo,hi)||
    !outside((uintptr_t)c,sizeof *c,lo,hi))return -1;
 int r=pnva_init(&s->media,c,lo,hi);return r;
}
int pnvf_handler(pnvf_service *s,uint32_t q[5]) {
 if(!s||!s->media.client||s->media.busy)return -1;
 uintptr_t a=(uintptr_t)q;
 if((a&3)||a<s->media.guest_begin||a>s->media.guest_end||20>s->media.guest_end-a)return -1;
 int r=-1;
 s->media.last_error=0;
 switch(q[0]) {
 case 1: /* Original creates synchronization state and initializes its bus.
          * Here PNV STATUS validates the already-bound virtual session. */
  s->initialized=0;r=pnva_status(&s->media);if(!r)s->initialized=1;break;
 case 7: /* Original destroys synchronization object. No media flush promise. */
  if(s->initialized){s->initialized=0;r=0;}break;
 case 0x64: /* Original10012c74 takes epilogue without argument/memory effects. */
  r=0;break;
 case 0x3f4: /* Only baseline transfer mode is supported; never advertise2. */
  if(q[3]==1)r=0;
  break;
 case 0x3f5:q[3]=1;r=0;break;
 case 0x82: /* Original ignores every notification except event0x17.
             * That event re-queries physical capability; do not fake it. */
  if(q[3]!=0x17)r=0;
  break;
 case 0x3f6: /* Bounded1024-block marker scan via existing virtual3ef path. */
  {
   if(!s->initialized){q[2]=(uint32_t)-1;s->media.last_error=PNV_INVALID;return -1;}
   uint32_t count=0;const uint32_t offsets[3]={0,1,63};
   s->media.busy=1;r=0;
   for(uint32_t block=0;block<1024&&r==0;block++)
    for(uint32_t j=0;j<3;j++) {
     uint8_t mark;int io=pnv_read(s->media.client,block*64+offsets[j],2048,&mark,1);
     if(io){r=-1;s->media.last_error=io;break;}
     if(mark!=255){count++;break;}
    }
   s->media.busy=0;
   /* Unlike original SPI driver, transport failure is not misreported as
    * a successfully counted bad block. Do not publish partial totals. */
   if(!r)q[3]=count;
   q[2]=(uint32_t)r;return r;
  }
  break;
 default:
  if(!s->initialized){q[2]=(uint32_t)-1;s->media.last_error=PNV_INVALID;return -1;}
  return pnva_handler(&s->media,q);
 }
 q[2]=(uint32_t)r;if(r&&s->media.last_error==0)s->media.last_error=PNV_INVALID;return r;
}

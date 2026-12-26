/* SPDX-License-Identifier: MIT
 * Only the two small directories and the OS header are read during discovery.
 * The input streams are gathered in their decode order before host detach. */
#include "boot_package.h"
#include "pn_unified.h"
#include "pn_compressed.h"
#include <string.h>
extern void* pn_fopen(const char*, const char*);
extern int pn_fclose(void*), pn_fseek(void*,long,int);
extern uint32_t pn_fread(void*,uint32_t,uint32_t,void*);
struct os {
    char magic[8];
    uint32_t id,body,inverse,disk,length,mask,resources,files_crc;
    uint8_t identity[32],pad[52];
    uint32_t crc;
};
_Static_assert(sizeof(struct os)==128,"PNOS header");
struct part { uint32_t id,off,n,prefix; };
struct index { char magic[8]; struct part parts[3]; uint32_t pad[2]; };
struct profile { uint32_t family; uint8_t identity[32]; char label[28]; };
_Static_assert(sizeof(struct profile)==64,"Guest profile");
struct plan {
    struct profile profile;
    struct os os;
    char guest[128],host[128];
    struct part g,h;
};
static int same8(const char* a,const char* b){
    for(unsigned i=0;i<8;i++)if(a[i]!=b[i])return 0;
    return 1;
}
static int read_at(const char* path,uint32_t offset,void* out,unsigned bytes){
    void* f=pn_fopen(path,"rb");
    if(!f)return 0;
    int ok=(!offset||!pn_fseek(f,offset,0))&&pn_fread(out,1,bytes,f)==bytes;
    return !pn_fclose(f)&&ok;
}
static int part(const char* path,const char* tag,uint32_t id,struct part* found){
    struct index idx;
    if(!read_at(path,0,&idx,sizeof(idx))||!same8(idx.magic,tag))return 0;
    for(unsigned i=0;i<3;i++){
        struct part p=idx.parts[i];
        if(p.id==id && p.off>=64 && p.off<16u<<20 && p.n && p.n<8u<<20){
            *found=p;
            return 1;
        }
    }
    return 0;
}
/* Product class is the high byte of a PNOS ID. A debug build may
 * select a CAS guest on a CX only with the matching CX host bindings.
 * Neither mode permits loading a CM resident on CX or vice versa. */
static int compatible(int cx,uint32_t family,uint32_t id) {
    if(family!=(cx?1u:2u))return 0;
    const unsigned product=id>>24;
    if(!cx)return product==0x1eu;
#if defined(PN_DEBUG_ALLOW_CAS) && PN_DEBUG_ALLOW_CAS
    if(product==0x1eu)return 1;
#endif
    return product==0x1du;
}
static unsigned plan(const char* path,int cx,struct plan* p){
    unsigned n=0;
    for(unsigned i=0;path[i];i++)if(path[i]=='/')n=i;
    if(n<3 || path[n-3]!='/' || n-2+sizeof("runtime/guest.pnrt.tns")>128)return 0;
    memcpy(p->host,path,n-2);
    memcpy(p->guest,path,n-2);
    memcpy(p->host+n-2,"runtime/host.pnrt.tns",sizeof("runtime/host.pnrt.tns"));
    memcpy(p->guest+n-2,"runtime/guest.pnrt.tns",sizeof("runtime/guest.pnrt.tns"));
    struct os* o=&p->os;
    if(!read_at(path,0,o,sizeof(*o))||!same8(o->magic,"PNOS0001")||
       o->crc!=pncp_crc32_extend(0,o,124)||!o->id||
       o->body<12||o->body>16u<<20||o->inverse>16u<<20||o->length>16u<<20||
       o->disk!=128+o->body+o->inverse||!o->length||
       !part(p->host,"PNHOST01",o->id,&p->h)||!part(p->guest,"PNGUES01",o->id,&p->g)||
       p->g.n<128||p->g.prefix>=p->g.n-128||p->g.off<64+sizeof(p->profile)||
       !read_at(p->guest,p->g.off-sizeof(p->profile),&p->profile,sizeof(p->profile))||
       !compatible(cx,p->profile.family,o->id)||!p->profile.label[0]||p->profile.label[27])return 0;
    for(unsigned i=0;i<32;++i)if(p->profile.identity[i]!=o->identity[i])return 0;
    return p->g.n+o->body+p->h.n;
}
int pn_os_probe(const char* path,int cx,struct pn_os_info* info){
    struct plan p;
    if(!plan(path,cx,&p))return 0;
    info->os_id=p.os.id;
    info->disk_offset=p.os.disk;
    info->disk_bytes=p.os.length;
    info->resource_mask=p.os.mask;
    info->resource_bytes=p.os.resources;
    memcpy(info->label,p.profile.label,sizeof(info->label));
    return 1;
}
unsigned pn_boot_length(struct pn_disk_progress* ui){
    struct plan p;
    return plan(ui->payload,ui->cx,&p);
}
struct sink {
    struct pn_disk_progress* ui;
    void* owner;
    uint8_t* (*map)(void*,unsigned,unsigned*);
    unsigned size,done,crc;
};
static int append(struct sink* s,const char* name,unsigned off,unsigned bytes){
    void* f=pn_fopen(name,"rb");
    if(!f)return 0;
    int ok=!pn_fseek(f,off,0);
    while(ok && bytes){
        unsigned n=bytes<65536?bytes:65536;
        uint8_t* next=s->map(s->owner,s->done,&n);
        if(!next||!n||n>bytes||n> s->size-s->done||pn_fread(next,1,n,f)!=n){
            ok=0;break;
        }
        if(s->done>=128)s->crc=pncp_crc32_extend(s->crc,next,n);
        s->done+=n;
        bytes-=n;
        pn_image_progress(s->ui,s->done,s->size);
    }
    return !pn_fclose(f)&&ok;
}
int pn_read_boot_scatter(struct pn_disk_progress* ui,void* owner,
                         uint8_t* (*map)(void*,unsigned,unsigned*),unsigned size){
    struct plan p;
    struct sink s={ui,owner,map,size,0,0};
    if(!size||plan(ui->payload,ui->cx,&p)!=size||
       !append(&s,p.guest,p.g.off,128))return -51;
    unsigned n=128;
    uint8_t* header=map(owner,0,&n);
    if(!header||n<128)return -51;
    uint32_t expected;
    memcpy(&expected,header+36,sizeof(expected));
    if(!append(&s,ui->payload,128,p.os.body)||
       !append(&s,p.guest,p.g.off+128,p.g.prefix)||
       !append(&s,p.host,p.h.off,p.h.n)||
       !append(&s,p.guest,p.g.off+128+p.g.prefix,p.g.n-128-p.g.prefix)||
       s.done!=size||s.crc!=expected)return -51;
    return 0;
}
static uint8_t* linear(void* owner,unsigned off,unsigned* n){
    (void)n;
    return (uint8_t*)owner+off;
}
int pn_read_boot(struct pn_disk_progress* ui,uint8_t* dst,uint32_t size){
    return pn_read_boot_scatter(ui,dst,linear,size);
}

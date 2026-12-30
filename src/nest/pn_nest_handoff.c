/* SPDX-License-Identifier: MIT */
#include "pn_nest_handoff.h"
#include "pn_nest_setup31.h"
static uint32_t host_signature(void) {
#ifdef PN_WARM_ENTRY
    extern uint32_t pw_signature(void);
    return pw_signature();
#elif defined(PN_UNIFIED)
    const struct pnnest_rel_host *host=pnnest_launcher_rel();
    return host?host->signature:0;
#else
    return PNNEST_STOCK_SIGNATURE;
#endif
}
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static void copy(void *a,const void *b,uint32_t n){uint8_t *p=a;const uint8_t *q=b;while(n--)*p++=*q++;}
static int absolute(const char *s,uint32_t n) {
    uint32_t begin=1;if(!n||n>=256||s[0]!='/')return 0;
    if(n==1)return 1;
    for(uint32_t i=1;i<=n;i++) {
        if(i==n||s[i]=='/') {
            uint32_t part=i-begin;if(!part||(part==1&&s[begin]=='.')||
                (part==2&&s[begin]=='.'&&s[begin+1]=='.')||s[i-1]=='.'||s[i-1]==' ')return 0;
            begin=i+1;
        }else if((uint8_t)s[i]<32||s[i]==127||s[i]=='\\'||s[i]==':'||s[i]=='*'||s[i]=='?')return 0;
    }
    return 1;
}
int pnnest_launcher_queue(const char *program,char out[256]) {
    uint32_t n=length(program),slash=0;
    if(!out||!absolute(program,n))return -6101;
    for(uint32_t i=0;i<n;i++)if(program[i]=='/')slash=i;
    if(slash+1==n||slash+7>=256)return -6101;
    if(slash)copy(out,program,slash);
    copy(out+slash,"/nest/",7);return 0;
}
static uint32_t crc(const struct pnnest_handoff *r) {
    const uint8_t *p=(const uint8_t *)r;uint32_t c=~0u;
    for(uint32_t i=0;i<sizeof(*r);i++) {
        uint8_t b=i>=24&&i<32?0:p[i];c^=b;
        for(uint32_t j=0;j<8;j++)c=(c>>1)^(0xedb88320u&((uint32_t)0-(c&1)));
    }
    return ~c;
}
static int overlap(const void *a,uint32_t n,const void *b,uint32_t m) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return x<y?y-x<n:x-y<m;
}
static int trailing_zero(const char *s,uint32_t n) {
    for(uint32_t i=n+1;i<256;i++)if(s[i])return 0;
    return 1;
}
int pnnest_handoff_valid(const struct pnnest_handoff *r,uint32_t bytes,uint32_t signature) {
    if(!r||bytes!=PNNEST_BOOT_CONTEXT_BYTES||!signature||signature!=host_signature()||
       r->magic!=PNNEST_HANDOFF_MAGIC||r->version!=PNNEST_HANDOFF_VERSION||r->bytes!=sizeof(*r)||
       r->context_bytes!=bytes||r->stock_signature!=signature||r->reserved>1||
       r->commit!=(PNNEST_HANDOFF_MAGIC^r->crc32)||r->crc32!=crc(r))return 0;
    uint32_t q=length(r->launcher_queue),d=length(r->host_documents);
    if(q==256||d==256||!trailing_zero(r->launcher_queue,q)||!trailing_zero(r->host_documents,d))return 0;
    if(r->reserved==1) {
        if(q<8||d<4||r->launcher_queue[0]!='A'||r->host_documents[0]!='A'||
           r->launcher_queue[1]!=':'||r->host_documents[1]!=':'||
           r->launcher_queue[2]!='\\'||r->host_documents[2]!='\\'||
           r->launcher_queue[q-1]!='\\'||r->host_documents[d-1]!='\\')return 0;
        char path[256];
        for(uint32_t which=0;which<2;which++) {
            const char *native=which?r->host_documents:r->launcher_queue;uint32_t n=which?d:q;
            for(uint32_t i=2;i<n-1;i++)path[i-2]=native[i]=='\\'?'/':native[i];
            path[n-3]=0;if(!absolute(path,n-3))return 0;
        }
        const char *tail="\\nest\\";
        for(uint32_t i=0;i<6;i++)if(r->launcher_queue[q-6+i]!=tail[i])return 0;
    } else {
        if(q<6||!absolute(r->launcher_queue,q-1)||r->launcher_queue[q-1]!='/'||!absolute(r->host_documents,d))return 0;
        const char *tail="/nest/";
        for(uint32_t i=0;i<6;i++)if(r->launcher_queue[q-6+i]!=tail[i])return 0;
    }
    return 1;
}
int pnnest_handoff_capture(struct pnnest_handoff *out,uint32_t bytes,
    const char *program,const char *docs,uint32_t signature) {
    uint32_t p=length(program),d=length(docs);
    if(!out||bytes!=PNNEST_BOOT_CONTEXT_BYTES||signature!=0x102dc6b0u||p==256||d==256||
       overlap(out,sizeof(*out),program,p+1)||overlap(out,sizeof(*out),docs,d+1))return -6101;
    if(d>1&&docs[d-1]=='/')--d;
    if(!absolute(docs,d))return -6101;
    struct pnnest_handoff value={0};
    if(pnnest_launcher_queue(program,value.launcher_queue))return -6101;
    copy(value.host_documents,docs,d);value.magic=PNNEST_HANDOFF_MAGIC;value.version=PNNEST_HANDOFF_VERSION;
    value.bytes=sizeof(value);value.context_bytes=bytes;value.stock_signature=signature;
    value.crc32=crc(&value);value.commit=value.magic^value.crc32;
    copy(out,&value,sizeof(value));return 0;
}

int pnnest_handoff_capture_native(struct pnnest_handoff *out,uint32_t bytes,
                                  const char *program,uint32_t signature) {
    const struct pnnest_rel_host *host=pnnest_launcher_rel();
    if(!host||host->mount||!host->resolver||signature!=host->signature||!out)return -6101;
    typedef const char *(*getter)(void);
    typedef void (*converter)(char *,const char *);
    typedef int32_t (*drive_getter)(void);
    typedef uintptr_t (*resolver)(const char *);
    const char *docs=((getter)(uintptr_t)0x10005d40u)();
    struct pnnest_handoff value={0};
    if(pnnest_handoff_capture(&value,bytes,program,docs,signature))return -6101;
    if(length(value.launcher_queue)>252||length(value.host_documents)>251)return -6101;
    if(((drive_getter)(uintptr_t)host->drive_getter)()!=0)return -6101;
    char queue[256],documents[256];
    ((converter)(uintptr_t)host->converter)(queue,value.launcher_queue);
    ((converter)(uintptr_t)host->converter)(documents,value.host_documents);
    uint32_t d=length(documents);if(!d||d>253||length(queue)>254)return -6101;
    if(documents[d-1]!='\\'){documents[d++]='\\';documents[d]=0;}
    uintptr_t qm=((resolver)(uintptr_t)host->resolver)(queue);
    uintptr_t dm=((resolver)(uintptr_t)host->resolver)(documents);
    if(!qm||qm!=dm||(qm&3)||qm<0x10000000u||qm>0x11ffffe0u)return -6101;
    uint32_t table=*(const volatile uint32_t *)qm;
    if(table<0x10000000u||table>0x11ffffe0u||(table&3)||
       *(const volatile uint32_t *)(uintptr_t)(table+0x10)!=host->open)return -6101;
    /* The canonicalizer's A: index is not the REL drive handle. Ordinary
     * returned stock has handle1. Match the actual single mounted drive,
     * using the same read-only identity as the existing live admission. */
    uint32_t drive=*(const volatile uint32_t *)(uintptr_t)host->drive_head;
    if((drive&3)||drive<0x10000000u||drive>0x11fffdd8u||
       *(const volatile uint32_t *)(uintptr_t)(drive+4)||
       *(const volatile uint32_t *)(uintptr_t)(drive+0x10)!=0x55aaaa55u||
       *(const volatile uint32_t *)(uintptr_t)(drive+0x220)!=1u||
       *(const volatile uint16_t *)(uintptr_t)(drive+0x21c)!=
           *(const volatile uint16_t *)(qm+0x16))return -6101;
    for(uint32_t i=0;i<256;i++)value.launcher_queue[i]=value.host_documents[i]=0;
    copy(value.launcher_queue,queue,length(queue)+1);copy(value.host_documents,documents,d+1);
    value.reserved=1;value.crc32=crc(&value);value.commit=value.magic^value.crc32;
    if(!pnnest_handoff_valid(&value,bytes,signature))return -6101;
    copy(out,&value,sizeof(value));return 0;
}
int pnnest_handoff_install_authority(const struct pnnest_handoff *r,uint32_t context_bytes,
    uint32_t signature,void *target,uint32_t target_bytes,uint32_t epoch) {
    if(!pnnest_handoff_valid(r,context_bytes,signature)||r->reserved!=1||!target||
       ((uintptr_t)target&3)||target_bytes!=528||!epoch||overlap(r,sizeof(*r),target,target_bytes))return -6101;
    uint8_t *p=target;for(uint32_t i=0;i<target_bytes;i++)if(p[i])return -6101;
    uint32_t *header=target;header[0]=0x414e4e50u;header[1]=PNNEST_HANDOFF_VERSION;header[2]=epoch;header[3]=528;
    copy(p+16,r->launcher_queue,256);copy(p+272,r->host_documents,256);return 0;
}


int pnnest_handoff_native_paths(struct pnnest_handoff *dst,const char *program,const char *docs) {
    uint32_t n=length(program),d=length(docs);
    if(!dst||n<4||n>=256||d<3||d>=255)return -6101;
    while(n&&program[n-1]!='\\')--n;
    if(n<3||n+sizeof("nest\\")>256)return -6101;
    struct pnnest_handoff value={0};
    value.magic=PNNEST_HANDOFF_MAGIC;value.version=PNNEST_HANDOFF_VERSION;
    value.bytes=sizeof(value);value.context_bytes=PNNEST_BOOT_CONTEXT_BYTES;
    value.stock_signature=host_signature();value.reserved=1;
    copy(value.launcher_queue,program,n);
    copy(value.launcher_queue+n,"nest\\",sizeof("nest\\"));
    copy(value.host_documents,docs,d);
    if(docs[d-1]!='\\')value.host_documents[d++]='\\';
    if(n<d)return -6101;
    for(uint32_t i=0;i<d;i++){
        uint8_t a=value.launcher_queue[i],b=value.host_documents[i];
        if(a>='A'&&a<='Z')a+=32;
        if(b>='A'&&b<='Z')b+=32;
        if(a!=b)return -6101;
    }
    value.crc32=crc(&value);value.commit=value.magic^value.crc32;
    if(!pnnest_handoff_valid(&value,PNNEST_BOOT_CONTEXT_BYTES,value.stock_signature))return -6101;
    copy(dst,&value,sizeof(value));return 0;
}

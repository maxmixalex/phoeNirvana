/* SPDX-License-Identifier: MIT */
#include "pn_nest_rel31.h"
#include "../native_app/pn_ndless_resource.h"
#include "../stock_container/rel31_file_service.h"
#include <stddef.h>
static void copy(void *a,const void *b,uint32_t n){uint8_t *p=a;const uint8_t *q=b;while(n--)*p++=*q++;}
static void zero(void *a,uint32_t n){uint8_t *p=a;while(n--)*p++=0;}
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static uint8_t lower(uint8_t x){return x>='A'&&x<='Z'?(uint8_t)(x+32):x;}
static uint32_t le32(const uint8_t *p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int directory_valid(const char *s) {
    uint32_t n=length(s),start=3;
    if(n<5||n>240||s[0]<'A'||s[0]>'Z'||s[1]!=':'||s[2]!='\\'||s[n-1]!='\\')return 0;
    for(uint32_t i=3;i<n;i++) {
        uint8_t c=(uint8_t)s[i];
        if(c<32||c==127||c=='/'||c==':'||c=='*'||c=='?')return 0;
        if(c=='\\') {
            uint32_t m=i-start;
            if(!m||(m==1&&s[start]=='.')||(m==2&&s[start]=='.'&&s[start+1]=='.')||
               s[i-1]=='.'||s[i-1]==' ')return 0;
            start=i+1;
        }
    }
    return 1;
}
static int root_valid(const char*s){
    uint32_t n=length(s);if(n<8||!directory_valid(s))return 0;
    return s[n-6]=='\\'&&lower((uint8_t)s[n-5])=='n'&&lower((uint8_t)s[n-4])=='e'&&
        lower((uint8_t)s[n-3])=='s'&&lower((uint8_t)s[n-2])=='t';
}
static int native_path(struct pnnest_rel31 *s,const char *read_root,const char *relative,int pattern) {
    uint32_t root=length(read_root),n=length(relative);
    if(n==256||(n&&!pnnest_path_valid(relative))||(!pattern&&!n)||root+n+(pattern?(n?2u:1u):0u)>=256)return PNNEST_INVALID;
    copy(s->native_path,read_root,root);
    for(uint32_t i=0;i<n;i++)s->native_path[root+i]=relative[i]=='/'?'\\':relative[i];
    uint32_t used=root+n;
    if(pattern){if(n)s->native_path[used++]='\\';s->native_path[used++]='*';}
    s->native_path[used]=0;return 0;
}
static int path_kind(struct pnnest_rel31 *s,int directory) {
    uint8_t attributes=0;
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    int32_t rc=s->api->attributes(&attributes,s->native_path);
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    if(rc)return rc==PNNEST_REL31_END?PNNEST_ABSENT:PNNEST_IO;
    if((attributes&14)||!!(attributes&16)!=!!directory)return PNNEST_CONFLICT;
    return 0;
}
int pnnest_rel31_bind(struct pnnest_rel31 *s,const struct pnnest_rel31_api *a,
    const char *root,uint32_t epoch,int (*lease)(void *,uint32_t),void *owner) {
    if(!s||s->epoch||s->busy||s->faulted||!a||!a->first||!a->next||!a->end||
       !a->open||!a->seek||!a->read||!a->close||!a->attributes||!root_valid(root)||!epoch||!lease)return PNNEST_INVALID;
    s->api=a;s->epoch=epoch;s->lease=lease;s->owner=owner;copy(s->queue_root,root,length(root)+1);return 0;
}
static int journal_name(const char *name) {
    static const char prefix[]=".pnnest-";
    if(length(name)!=80)return 0;
    for(uint32_t i=0;i<8;i++)if(name[i]!=prefix[i])return 0;
    if((name[8]!='1'&&name[8]!='2')||name[9]!='-'||name[74]!='-')return 0;
    for(uint32_t i=10;i<74;i++)if(!((name[i]>='0'&&name[i]<='9')||(name[i]>='a'&&name[i]<='f')))return 0;
    if(!((name[75]>='0'&&name[75]<='3')||(name[75]>='a'&&name[75]<='p')))return 0;
    return name[76]=='.'&&name[77]=='j'&&name[78]=='r'&&name[79]=='n';
}
static int enumeration(struct pnnest_rel31 *s,struct pnnest_rel31_request *q,const char *read_root,const char *relative,int journals) {
    if(q->cursor>=PNNEST_REL31_ENUM_LIMIT)return PNNEST_LIMIT;
    int rc=0;
    if(journals) {
        if(relative[0]||q->offset||q->bytes||q->expected_size)return PNNEST_INVALID;
        /* Only the trusted, bound root supplies this parent. No guest root,
         * directory name or arbitrary path can reach this enumeration. */
        uint32_t root=length(s->queue_root);
        if(!root_valid(s->queue_root))return PNNEST_INVALID;
        root-=5;copy(s->native_path,s->queue_root,root);
        s->native_path[root]='*';s->native_path[root+1]=0;
    } else {rc=native_path(s,read_root,relative,1);if(rc)return rc;}
    uint32_t pattern=length(s->native_path)-2;
    if(journals&&pattern==2)++pattern; /* Keep the slash of a volume root. */
    char delimiter=s->native_path[pattern];s->native_path[pattern]=0;
    rc=path_kind(s,1);s->native_path[pattern]=delimiter;if(rc)return rc;
    zero(s->directory,sizeof(s->directory));
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    int32_t lower=PNNEST_IO;
    int32_t native=s->api->first(s->directory,s->native_path,q->sequence,&lower);
    uint32_t opened=native==0||le32(s->directory+0x128)!=0;
    if(opened)++s->opened;
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    if((native==0&&lower!=0)||(native!=0&&(native!=PNNEST_REL31_END||lower!=18)))rc=PNNEST_IO;
    uint32_t index=0;
    while(!rc&&native==0&&(index<q->cursor||
          (journals&&!journal_name((const char *)s->directory+13)))) {
        if(index+1>=PNNEST_REL31_ENUM_LIMIT){rc=PNNEST_LIMIT;break;}
        if(s->lease(s->owner,s->epoch)){rc=PNNEST_IO;break;}
        lower=PNNEST_IO;native=s->api->next(s->directory,q->sequence,&lower);++index;
        if(s->lease(s->owner,s->epoch)){rc=PNNEST_IO;break;}
        if((native==0&&lower!=0)||(native!=0&&(native!=PNNEST_REL31_END||lower!=18)))rc=PNNEST_IO;
    }
    if(!rc&&native==0) {
        const char *name=(const char *)s->directory+13;uint32_t n=length(name),base=length(relative);
        if(!n||n>255||base+n+(base?1u:0u)>=256)rc=PNNEST_INVALID;
        else {
            if(base){copy(q->path,relative,base);q->path[base++]='/';}
            copy(q->path+base,name,n+1);
            uint32_t attr=s->directory[0x10d];
            q->size=le32(s->directory+0x120);q->next_cursor=index+1;
            q->kind=attr&16?PNNEST_DIRECTORY:PNNEST_REGULAR;
            /* Internal journal names are deliberately reserved by the public
             * transfer-path policy; the exact journal predicate admitted them. */
            if((attr&14)||(!journals&&!pnnest_path_valid(q->path)))q->kind=PNNEST_OTHER;
        }
    } else if(!rc)rc=native==PNNEST_REL31_END?PNNEST_ABSENT:PNNEST_IO;
    if(opened) {
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        int32_t close=s->api->end(s->directory);
        if(close||s->lease(s->owner,s->epoch))rc=PNNEST_IO;
        else ++s->closed;
    }
    return rc;
}
static int read_chunk(struct pnnest_rel31 *s,struct pnnest_rel31_request *q,const char *read_root,const char *relative) {
    if(!q->bytes||q->bytes>PNNEST_BUFFER_BYTES||q->expected_size>PNNEST_MAX_FILE_BYTES||
       q->offset>q->expected_size)return PNNEST_INVALID;
    int rc=native_path(s,read_root,relative,0);if(rc)return rc;
    rc=path_kind(s,0);if(rc)return rc;
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    int32_t fd=s->api->open(0,s->native_path,0,0x100);
    if(fd>=0)++s->opened;
    if(s->lease(s->owner,s->epoch)||fd<0)return PNNEST_IO;
    int32_t native=s->api->seek(fd,0,2);
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    if(native<0||(uint32_t)native!=q->expected_size)rc=PNNEST_CONFLICT;
    if(!rc&&s->lease(s->owner,s->epoch))rc=PNNEST_IO;
    if(!rc) {
        native=s->api->seek(fd,(int32_t)q->offset,0);
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        if(native!=(int32_t)q->offset)rc=PNNEST_IO;
    }
    if(!rc) {
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        uint32_t expected=q->expected_size-q->offset;if(expected>q->bytes)expected=q->bytes;
        native=s->api->read(fd,s->bounce,q->bytes);
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        if(native!=(int32_t)expected)rc=PNNEST_IO;
        else q->returned=expected;
    }
    if(!rc) {
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        native=s->api->seek(fd,0,2);
        if(s->lease(s->owner,s->epoch))return PNNEST_IO;
        if(native!=(int32_t)q->expected_size)rc=PNNEST_CONFLICT;
    }
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    native=s->api->close(fd);
    if(native||s->lease(s->owner,s->epoch))rc=PNNEST_IO;else ++s->closed;
    if(!rc){copy(q->data,s->bounce,q->returned);q->size=q->expected_size;}
    return rc;
}
int pnnest_rel31_request_root(struct pnnest_rel31 *s,struct pnnest_rel31_request *shared,const char *read_root) {
    char path[256];struct pnnest_rel31_request q;
    if(!s||!shared||!s->epoch||!s->api||s->busy||s->faulted)return PNNEST_BUSY;
    if(!directory_valid(read_root))return PNNEST_INVALID;
    /* Snapshot the small control block; bounce output is not shared native I/O. */
    q.operation=shared->operation;q.sequence=shared->sequence;q.cursor=shared->cursor;
    q.offset=shared->offset;q.bytes=shared->bytes;q.expected_size=shared->expected_size;
    copy(path,shared->path,sizeof(path));
    shared->returned=shared->next_cursor=shared->size=shared->kind=0;
    shared->status=PNNEST_INVALID;
    if(!q.sequence||q.sequence<=s->last_sequence||length(path)==256||
       (q.operation!=PNNEST_REL31_LIST&&q.operation!=PNNEST_REL31_READ&&
        q.operation!=PNNEST_REL31_JOURNALS))return PNNEST_INVALID;
    s->busy=1;int rc=s->lease(s->owner,s->epoch)?PNNEST_IO:0;
    q.returned=q.next_cursor=q.size=q.kind=0;q.path[0]=0;
    if(!rc)rc=q.operation==PNNEST_REL31_READ?read_chunk(s,&q,read_root,path):
        enumeration(s,&q,read_root,path,q.operation==PNNEST_REL31_JOURNALS);
    if(!rc&&s->lease(s->owner,s->epoch))rc=PNNEST_IO;
    if(!rc) {
        shared->returned=q.returned;shared->next_cursor=q.next_cursor;shared->size=q.size;shared->kind=q.kind;
        if(q.operation!=PNNEST_REL31_READ)copy(shared->path,q.path,length(q.path)+1);
        else copy(shared->data,q.data,q.returned);
    }
    if(rc==PNNEST_IO)s->faulted=1;
    s->last_sequence=q.sequence;s->busy=0;shared->status=rc;return rc;
}
int pnnest_rel31_request(struct pnnest_rel31*s,struct pnnest_rel31_request*q){
    return pnnest_rel31_request_root(s,q,s?s->queue_root:0);
}
int pnnest_rel31_resource_request(struct pnnest_rel31*s,struct pnnest_rel31_request*q){
    if(!s||!q||!root_valid(s->queue_root)||q->operation!=PNNEST_REL31_READ||
       q->cursor||q->expected_size!=PNND_RESOURCE_BYTES)return PNNEST_INVALID;
    for(uint32_t i=0;i<sizeof(q->path);i++)if(q->path[i])return PNNEST_INVALID;
    /* The private bound launcher path, not the request, supplies this root.
     * Its capability is separately admitted by the resident v2 authority. */
    char root[256];uint32_t n=length(s->queue_root)-5u;
    if(n+sizeof("ndless\\")>sizeof(root))return PNNEST_INVALID;
    copy(root,s->queue_root,n);copy(root+n,"ndless\\",sizeof("ndless\\"));
    copy(q->path,PNND_RESOURCE_NAME,sizeof(PNND_RESOURCE_NAME));
    int rc=pnnest_rel31_request_root(s,q,root);q->path[0]=0;return rc;
}
/* This private record is never supplied by a gateway caller. Counters are
 * monotonic across scopes; status/kind are invalidated before every call.
 * Missing, duplicate, nested, stale or wrong-kind receipts are hard failures. */
volatile struct pnnest_rel31_observation pnnest_rel31_observer;
const uint32_t pnnest_rel31_observer_bytes=sizeof(pnnest_rel31_observer);
const uint32_t pnnest_rel31_observer_protocol[4]={0x4f524e50u,1,0x10396b4cu,0x10396d90u};
static int scope_begin(uint32_t kind,uint32_t sequence,uint32_t *before) {
    if(pnnest_rel31_observer.active||pnnest_rel31_observer.busy){pnnest_rel31_observer.fault=1;return PNNEST_IO;}
    if(!sequence||sequence<pnnest_rel31_observer.last_sequence||pnnest_rel31_observer.calls==UINT32_MAX)return PNNEST_IO;
    *before=pnnest_rel31_observer.calls;pnnest_rel31_observer.active=1;pnnest_rel31_observer.sequence=sequence;pnnest_rel31_observer.last_sequence=sequence;
    pnnest_rel31_observer.expected=kind;pnnest_rel31_observer.kind=0;pnnest_rel31_observer.status=PNNEST_IO;pnnest_rel31_observer.fault=0;return 0;
}
static int scope_end(uint32_t kind,uint32_t sequence,uint32_t before,int32_t *status) {
    int valid=pnnest_rel31_observer.active&&pnnest_rel31_observer.sequence==sequence&&!pnnest_rel31_observer.busy&&!pnnest_rel31_observer.fault&&
        pnnest_rel31_observer.expected==kind&&pnnest_rel31_observer.kind==kind&&pnnest_rel31_observer.calls==before+1;
    pnnest_rel31_observer.active=0;pnnest_rel31_observer.expected=0;
    if(!valid)return PNNEST_IO;
    *status=pnnest_rel31_observer.status;return 0;
}
static uint32_t observe_enter(uint32_t kind) {
    if(pnnest_rel31_observer.active&&(pnnest_rel31_observer.busy||pnnest_rel31_observer.expected!=kind))pnnest_rel31_observer.fault=1;
    uint32_t outer=!pnnest_rel31_observer.busy;pnnest_rel31_observer.busy=1;return outer;
}
static void observe_leave(uint32_t kind,int32_t status,uint32_t outer) {
    if(pnnest_rel31_observer.calls==UINT32_MAX)pnnest_rel31_observer.fault=1;else ++pnnest_rel31_observer.calls;
    pnnest_rel31_observer.kind=kind;pnnest_rel31_observer.status=status;
    if(outer)pnnest_rel31_observer.busy=0;
}
#if defined(PN_RESIDENT_COMPACT)
#define PNNEST_REL_ARM __attribute__((target("arm")))
#else
#define PNNEST_REL_ARM
#endif
PNNEST_REL_ARM int32_t pnnest_rel31_first_lower(uint32_t volume,const char *pattern,uint32_t required,uint32_t allowed,void *info) {
    uint32_t outer=observe_enter(1);
    int32_t rc=((int32_t (*)(uint32_t,const char *,uint32_t,uint32_t,void *))(uintptr_t)0x1039d64cu)
        (volume,pattern,required,allowed,info);
    observe_leave(1,rc,outer);return rc;
}
PNNEST_REL_ARM int32_t pnnest_rel31_next_lower(void *info) {
    uint32_t outer=observe_enter(2);
    int32_t rc=((int32_t (*)(void *))(uintptr_t)0x1039d798u)(info);
    observe_leave(2,rc,outer);return rc;
}
static int32_t observed_first(void *info,const char *path,uint32_t sequence,int32_t *status) {
    uint32_t before;int rc=scope_begin(1,sequence,&before);if(rc)return rc;
    int32_t native=((int32_t (*)(void *,const char *))(uintptr_t)0x10396a1cu)(info,path);
    rc=scope_end(1,sequence,before,status);return rc?rc:native;
}
static int32_t observed_next(void *info,uint32_t sequence,int32_t *status) {
    uint32_t before;int rc=scope_begin(2,sequence,&before);if(rc)return rc;
    int32_t native=((int32_t (*)(void *))(uintptr_t)0x10396c88u)(info);
    rc=scope_end(2,sequence,before,status);return rc?rc:native;
}
const struct pnnest_rel31_api *pnnest_rel31_cm_api(void) {
#if defined(PN_STOCK31_SIGNATURE)
    return NULL;
#else
    static const struct pnnest_rel31_api api={
        observed_first,observed_next,
        (int32_t (*)(void *))(uintptr_t)0x10396e34u,
        (int32_t (*)(uint32_t,const char *,uint32_t,uint32_t))(uintptr_t)PNSC_REL31_OPEN,
        (int32_t (*)(int32_t,int32_t,uint32_t))(uintptr_t)PNSC_REL31_SEEK,
        (int32_t (*)(int32_t,void *,uint32_t))(uintptr_t)PNSC_REL31_READ,
        (int32_t (*)(int32_t))(uintptr_t)PNSC_REL31_CLOSE,
        (int32_t (*)(uint8_t *,const char *))(uintptr_t)0x10396fa8u};
    return &api;
#endif
}

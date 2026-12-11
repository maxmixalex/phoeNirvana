/* SPDX-License-Identifier: MIT */
#include "pn_nest_rel31.h"
#include "../stock_container/rel31_file_service.h"
#include <stddef.h>
static void copy(void *a,const void *b,uint32_t n){uint8_t *p=a;const uint8_t *q=b;while(n--)*p++=*q++;}
static void zero(void *a,uint32_t n){uint8_t *p=a;while(n--)*p++=0;}
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static uint8_t lower(uint8_t x){return x>='A'&&x<='Z'?(uint8_t)(x+32):x;}
static uint32_t le32(const uint8_t *p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int root_valid(const char *s) {
    uint32_t n=length(s),start=3;
    if(n<8||n>240||s[0]<'A'||s[0]>'Z'||s[1]!=':'||s[2]!='\\'||s[n-1]!='\\')return 0;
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
    return s[n-6]=='\\'&&lower((uint8_t)s[n-5])=='n'&&lower((uint8_t)s[n-4])=='e'&&
        lower((uint8_t)s[n-3])=='s'&&lower((uint8_t)s[n-2])=='t';
}
static int native_path(struct pnnest_rel31 *s,const char *relative,int pattern) {
    uint32_t root=length(s->queue_root),n=length(relative);
    if(n==256||(n&&!pnnest_path_valid(relative))||(!pattern&&!n)||root+n+(pattern?(n?2u:1u):0u)>=256)return PNNEST_INVALID;
    copy(s->native_path,s->queue_root,root);
    for(uint32_t i=0;i<n;i++)s->native_path[root+i]=relative[i]=='/'?'\\':relative[i];
    uint32_t used=root+n;
    if(pattern){if(n)s->native_path[used++]='\\';s->native_path[used++]='*';}
    s->native_path[used]=0;return 0;
}
int pnnest_rel31_bind(struct pnnest_rel31 *s,const struct pnnest_rel31_api *a,
    const char *root,uint32_t epoch,int (*lease)(void *,uint32_t),void *owner) {
    if(!s||s->epoch||s->busy||s->faulted||!a||!a->first||!a->next||!a->end||
       !a->open||!a->seek||!a->read||!a->close||!root_valid(root)||!epoch||!lease)return PNNEST_INVALID;
    s->api=a;s->epoch=epoch;s->lease=lease;s->owner=owner;copy(s->queue_root,root,length(root)+1);return 0;
}
static int enumeration(struct pnnest_rel31 *s,struct pnnest_rel31_request *q,const char *relative) {
    if(q->cursor>=PNNEST_REL31_ENUM_LIMIT)return PNNEST_LIMIT;
    int rc=native_path(s,relative,1);if(rc)return rc;
    zero(s->directory,sizeof(s->directory));
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    int32_t native=s->api->first(s->directory,s->native_path);uint32_t opened=native==0;
    if(opened)++s->opened;
    if(s->lease(s->owner,s->epoch))return PNNEST_IO;
    if(native!=0&&native!=PNNEST_REL31_END)return PNNEST_IO;
    uint32_t index=0;
    while(native==0&&index<q->cursor) {
        if(s->lease(s->owner,s->epoch)){rc=PNNEST_IO;break;}
        native=s->api->next(s->directory);++index;
        if(s->lease(s->owner,s->epoch)){rc=PNNEST_IO;break;}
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
            if((attr&14)||!pnnest_path_valid(q->path))q->kind=PNNEST_OTHER;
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
static int read_chunk(struct pnnest_rel31 *s,struct pnnest_rel31_request *q,const char *relative) {
    if(!q->bytes||q->bytes>PNNEST_BUFFER_BYTES||q->expected_size>PNNEST_MAX_FILE_BYTES||
       q->offset>q->expected_size)return PNNEST_INVALID;
    int rc=native_path(s,relative,0);if(rc)return rc;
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
int pnnest_rel31_request(struct pnnest_rel31 *s,struct pnnest_rel31_request *shared) {
    char path[256];struct pnnest_rel31_request q;
    if(!s||!shared||!s->epoch||!s->api||s->busy||s->faulted)return PNNEST_BUSY;
    /* Snapshot the small control block; bounce output is not shared native I/O. */
    q.operation=shared->operation;q.sequence=shared->sequence;q.cursor=shared->cursor;
    q.offset=shared->offset;q.bytes=shared->bytes;q.expected_size=shared->expected_size;
    copy(path,shared->path,sizeof(path));
    shared->returned=shared->next_cursor=shared->size=shared->kind=0;
    shared->status=PNNEST_INVALID;
    if(!q.sequence||q.sequence<=s->last_sequence||length(path)==256||
       (q.operation!=PNNEST_REL31_LIST&&q.operation!=PNNEST_REL31_READ))return PNNEST_INVALID;
    s->busy=1;int rc=s->lease(s->owner,s->epoch)?PNNEST_IO:0;
    q.returned=q.next_cursor=q.size=q.kind=0;q.path[0]=0;
    if(!rc)rc=q.operation==PNNEST_REL31_LIST?enumeration(s,&q,path):read_chunk(s,&q,path);
    if(!rc&&s->lease(s->owner,s->epoch))rc=PNNEST_IO;
    if(!rc) {
        shared->returned=q.returned;shared->next_cursor=q.next_cursor;shared->size=q.size;shared->kind=q.kind;
        if(q.operation==PNNEST_REL31_LIST)copy(shared->path,q.path,length(q.path)+1);
        else copy(shared->data,q.data,q.returned);
    }
    if(rc==PNNEST_IO)s->faulted=1;
    s->last_sequence=q.sequence;s->busy=0;shared->status=rc;return rc;
}
const struct pnnest_rel31_api *pnnest_rel31_cm_api(void) {
#if defined(PN_STOCK31_SIGNATURE)
    return NULL;
#else
    static const struct pnnest_rel31_api api={
        (int32_t (*)(void *,const char *))(uintptr_t)0x10396a1cu,
        (int32_t (*)(void *))(uintptr_t)0x10396c88u,
        (int32_t (*)(void *))(uintptr_t)0x10396e34u,
        (int32_t (*)(uint32_t,const char *,uint32_t,uint32_t))(uintptr_t)PNSC_REL31_OPEN,
        (int32_t (*)(int32_t,int32_t,uint32_t))(uintptr_t)PNSC_REL31_SEEK,
        (int32_t (*)(int32_t,void *,uint32_t))(uintptr_t)PNSC_REL31_READ,
        (int32_t (*)(int32_t))(uintptr_t)PNSC_REL31_CLOSE};
    return &api;
#endif
}

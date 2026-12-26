/* SPDX-License-Identifier: MIT */
#include "../save_service/pn_guest_64.h"
#include "pn_nest_cm24.h"
#include "pn_nest_sha256.h"
#include <stddef.h>
static uint32_t length(const char *s){if(!s)return 256;for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}
static void copy(void *a,const void *b,uint32_t n){uint8_t *p=a;const uint8_t *q=b;while(n--)*p++=*q++;}
static int equal(const void *a,const void *b,uint32_t n){const uint8_t *p=a,*q=b;while(n--)if(*p++!=*q++)return 0;return 1;}
static int directory(const char *s,uint32_t *out) {
    uint32_t n=length(s),begin=1;if(!n||n==256||s[0]!='/')return 0;
    if(n>1&&s[n-1]=='/')--n;
    if(n==1){*out=1;return 1;}
    for(uint32_t i=1;i<=n;i++) {
        if(i==n||s[i]=='/') {
            uint32_t m=i-begin;
            if(!m||(m==1&&s[begin]=='.')||(m==2&&s[begin]=='.'&&s[begin+1]=='.')||
               s[i-1]=='.'||s[i-1]==' ')return 0;
            begin=i+1;
        } else if((uint8_t)s[i]<32||s[i]==127||s[i]=='\\'||s[i]==':')return 0;
    }
    *out=n;return 1;
}
const char *pnnest_cm24_documents(void) {
    return ((const char *(*)(void))(uintptr_t)PNG_GET_DOCUMENTS_DIR)();
}
static int directory_kind(const struct pnnest_cm24_source *guard,
    int (*read_kind)(void *,const char *,uint32_t *),void *owner,const char *path) {
    uint32_t kind=PNNEST_OTHER;int rc=guard->lease(guard->owner);if(rc)return rc;
    int result=read_kind(owner,path,&kind);rc=guard->lease(guard->owner);if(rc)return rc;
    return result?result:kind==PNNEST_DIRECTORY?0:PNNEST_CONFLICT;
}
static int queue_path(const char *docs,char queue[PNNEST_CM24_QUEUE_BYTES],const char *suffix) {
    uint32_t n;
    if(!queue||!directory(docs,&n))return PNNEST_INVALID;
    uint32_t m=length(suffix);
    if(n+(n!=1)+m>CM24_CANONICAL_PATH_MAX_BYTES||n+(n!=1)+m+1>PNNEST_CM24_QUEUE_BYTES)return PNNEST_LIMIT;
    copy(queue,docs,n);
    if(n!=1)queue[n++]='/';
    copy(queue+n,suffix,m+1);
    return 0;
}
int pnnest_cm24_queue_path(const char *docs,char queue[PNNEST_CM24_QUEUE_BYTES]) {
    return queue_path(docs,queue,"phoeNirvana/nest");
}
int pnnest_cm24_legacy_queue_path(const char *docs,char queue[PNNEST_CM24_QUEUE_BYTES]) {
    return queue_path(docs,queue,"nest");
}
int pnnest_cm24_prepare_queue(const struct pnnest_cm24_source *guard,const char *docs,char queue[PNNEST_CM24_QUEUE_BYTES],
    int (*read_kind)(void *,const char *,uint32_t *),
    int (*make_directory)(void *,const char *),int (*native_sync)(void *),
    void *owner,uint32_t *created) {
    uint32_t n;if(!read_kind||!guard||!guard->lease||!guard->poll||
       !make_directory||!native_sync||!created||!queue||
       !directory(docs,&n))return PNNEST_INVALID;
    *created=0;
    int rc=pnnest_cm24_queue_path(docs,queue);if(rc)return rc;
    copy(queue,docs,n);queue[n]=0;
    rc=directory_kind(guard,read_kind,owner,queue);if(rc)return rc==PNNEST_ABSENT?PNNEST_IO:rc;
    for(uint32_t part=0;part<2;part++) {
        rc=queue_path(docs,queue,part?"phoeNirvana/nest":"phoeNirvana");if(rc)return rc;
        rc=directory_kind(guard,read_kind,owner,queue);
        if(rc!=PNNEST_ABSENT){if(rc)return rc;continue;}
        rc=guard->poll(guard->owner);if(rc)return rc;
        rc=guard->lease(guard->owner);if(rc)return rc;
        rc=make_directory(owner,queue);
        int lease=guard->lease(guard->owner);if(lease)return lease;
        if(rc)return rc;
        ++*created;
        rc=directory_kind(guard,read_kind,owner,queue);if(rc)return rc==PNNEST_ABSENT?PNNEST_IO:rc;
        /* Commit each created component before a later poll may defer the
         * child. Never rename/delete an existing legacy directory. */
        rc=guard->lease(guard->owner);if(rc)return rc;
        rc=native_sync(owner);if(rc)return rc<0?rc:PNNEST_IO;
        rc=guard->lease(guard->owner);if(rc)return rc;
    }
    return 0;
}
int pnnest_cm24_return_outcome(int result,int admission_refused,int (*confirm)(void *),void *owner,uint32_t *ready) {
    if(!ready)return PNNEST_INVALID;
    *ready=0;
    if(result==PNNEST_LOW_BATTERY||
       (admission_refused==1&&(result==PNNEST_NO_SPACE||result==PNNEST_NO_MEMORY))) {
        if(!confirm||confirm(owner)!=0x13ef)return PNNEST_CANCELLED;
    } else if(result!=0&&result!=PNNEST_ABSENT&&result!=PNNEST_PENDING_DURABILITY&&
              result!=PNNEST_CONFLICT&&result!=PNNEST_LIMIT)return result;
    *ready=1;return 0;
}
static int close_owned(struct pnnest_cm24_copy *c,const struct cm24_file_api *api,
                       const struct pnnest_cm24_source *source) {
    int rc=source->lease(source->owner);if(rc){c->faulted=1;return rc;}
    int32_t native=api->close(c->descriptor);
    rc=source->lease(source->owner);
    if(native||rc){c->faulted=1;return rc?rc:PNNEST_IO;}c->descriptor=-1;return 0;
}
static int observe(struct pnnest_cm24_copy *c,const struct cm24_file_api *api,
    const struct pnnest_cm24_source *source,const char *path,uint32_t bytes,int comparing) {
    struct cm24_nuc_stat before,after;struct sha sha;uint8_t digest[32];
    int rc=source->lease(source->owner);if(rc)return rc;
    int32_t native=api->stat(path,&before);
    rc=source->lease(source->owner);if(rc)return rc;
    if(native)return PNNEST_IO;
    if((before.mode&0xf000u)!=0x8000u||before.bytes!=bytes)return comparing?PNNEST_CONFLICT:PNNEST_IO;
    c->descriptor=api->open(path,0x01u,0);
    rc=source->lease(source->owner);if(rc)return rc;
    if(c->descriptor<0)return PNNEST_IO;
    uint32_t done=0;start(&sha);
    while(!rc&&done<bytes) {
        rc=source->poll(source->owner);if(rc)break;
        rc=source->lease(source->owner);if(rc)break;
        uint32_t n=bytes-done;if(n>PNNEST_BUFFER_BYTES)n=PNNEST_BUFFER_BYTES;
        native=api->read(c->descriptor,c->buffer,n);
        rc=source->lease(source->owner);if(rc)break;
        if(native!=(int32_t)n){rc=PNNEST_IO;break;}
        update(&sha,c->buffer,n);done+=n;
    }
    if(!rc) {
        native=api->read(c->descriptor,c->buffer,1);
        rc=source->lease(source->owner);if(!rc&&native)rc=PNNEST_IO;
    }
    int closed=close_owned(c,api,source);if(closed)return closed;
    if(rc)return rc;
    native=api->stat(path,&after);rc=source->lease(source->owner);if(rc)return rc;
    if(native)return PNNEST_IO;
    if(before.dev!=after.dev||before.ino!=after.ino||before.mode!=after.mode||
       before.bytes!=after.bytes||before.mtime!=after.mtime||before.ctime!=after.ctime)return comparing?PNNEST_CONFLICT:PNNEST_IO;
    finish(&sha,digest);
    if(comparing==2){copy(c->digest,digest,32);return 0;}
    return equal(digest,c->digest,32)?0:comparing?PNNEST_CONFLICT:PNNEST_IO;
}
static int copy_file(struct pnnest_cm24_copy *c,const struct cm24_file_api *api,
    const struct pnnest_cm24_source *source,const char *name,uint32_t bytes,
    int (*native_sync)(void *),void *sync_owner) {
    struct sha sha;uint32_t got;int rc;
    rc=source->lease(source->owner);if(rc)return rc;
    rc=source->poll(source->owner);if(rc)return rc;
    rc=source->target_absent(source->owner,c->target);if(rc)return rc;
    rc=source->lease(source->owner);if(rc)return rc;
    c->stage=1;
    /* Same-parent private name, exclusively created; no truncate or cleanup.
     * Counter is only current-session naming, never a durable identity. */
    uint32_t root=length(c->documents);copy(c->temporary,c->documents,root);
    if(root!=1)c->temporary[root++]='/';
    copy(c->temporary+root,".pnnest-",8);root+=8;
    static const char hex[]="0123456789abcdef";
    for(uint32_t i=0;i<8;i++)c->temporary[root+i]=hex[(c->attempt>>(28-4*i))&15];
    root+=8;copy(c->temporary+root,".tmp",5);
    c->descriptor=api->open(c->temporary,0x32u,0600u);
    rc=source->lease(source->owner);if(rc)return rc;
    if(c->descriptor<0) {
        int32_t *error=api->errno_addr();return error&&*error==17?PNNEST_CONFLICT:PNNEST_IO;
    }
    c->stage=2;start(&sha);
    while(c->copied<bytes) {
        uint32_t n=bytes-c->copied;if(n>PNNEST_BUFFER_BYTES)n=PNNEST_BUFFER_BYTES;
        rc=source->lease(source->owner);if(rc)break;
        rc=source->poll(source->owner);if(rc)break;
        rc=source->read(source->owner,name,c->copied,c->buffer,n,&got);if(rc)break;
        rc=source->lease(source->owner);if(rc)break;
        if(got!=n){rc=PNNEST_IO;break;}
        update(&sha,c->buffer,n);
        int32_t native=api->write(c->descriptor,c->buffer,n);
        rc=source->lease(source->owner);if(rc)break;
        if(native!=(int32_t)n){rc=PNNEST_IO;break;}
        c->copied+=n;
    }
    if(!rc) {
        rc=source->read(source->owner,name,bytes,c->buffer,1,&got);
        if(!rc&&got)rc=PNNEST_CONFLICT;
    }
    int closed=close_owned(c,api,source);if(closed)return closed;
    if(rc)return rc;
    finish(&sha,c->digest);c->stage=3;
    rc=observe(c,api,source,c->temporary,bytes,0);if(rc)return rc;
    if(source->phase){rc=source->phase(source->owner,PNNEST_READY,c->digest);if(rc)return rc;}
    rc=source->lease(source->owner);if(rc)return rc;
    rc=source->poll(source->owner);if(rc)return rc;
    rc=source->target_absent(source->owner,c->target);if(rc)return rc;
    rc=source->lease(source->owner);if(rc)return rc;
    c->stage=4;
    int32_t native=api->rename(c->temporary,c->target);
    rc=source->lease(source->owner);if(rc)return rc;
    if(native)return PNNEST_IO;
    c->stage=5;
    rc=observe(c,api,source,c->target,bytes,0);if(rc)return rc;
    rc=source->poll(source->owner);if(rc)return rc;
    rc=source->lease(source->owner);if(rc)return rc;
    rc=native_sync(sync_owner);if(rc)return rc<0?rc:PNNEST_IO;
    rc=source->lease(source->owner);if(rc)return rc;
    c->stage=6;
    return source->phase?source->phase(source->owner,PNNEST_PUBLISHED,c->digest):PNNEST_PENDING_DURABILITY;
}
int pnnest_cm24_copy_inbound(struct pnnest_cm24_copy *c,const struct cm24_file_api *api,
    const struct pnnest_cm24_source *source,const char *docs,const char *name,
    uint32_t bytes,int (*native_sync)(void *),void *sync_owner) {
    uint32_t root,n=length(name);
    if(!c||!api||!source||!source->read||!source->poll||!source->lease||!source->target_absent||!native_sync||
       !api->stat||!api->open||!api->read||!api->write||!api->close||!api->rename||
       !api->unlink||!api->errno_addr||!directory(docs,&root)||!pnnest_path_valid(name)||
       bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_INVALID;
    /* Original CM24 POSIX/REL component evidence covers strict UTF-8 names,
     * interior spaces, exact enumeration and native no-replace case conflicts. */
    for(uint32_t i=0;i<n;i++)if(name[i]=='/')return PNNEST_UNSUPPORTED;
    if(root+(root!=1)+n>CM24_CANONICAL_PATH_MAX_BYTES||root+22>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_LIMIT;
    if(c->busy||c->faulted)return PNNEST_BUSY;
    if(c->attempt==UINT32_MAX)return PNNEST_LIMIT;
    c->busy=1;++c->attempt;c->stage=c->copied=0;c->descriptor=-1;
    copy(c->documents,docs,root);c->documents[root]=0;
    copy(c->target,c->documents,root);if(root!=1)c->target[root++]='/';
    copy(c->target+root,name,n+1);
    int rc=copy_file(c,api,source,name,bytes,native_sync,sync_owner);
    if(rc<0&&rc!=PNNEST_CONFLICT&&rc!=PNNEST_LOW_BATTERY&&rc!=PNNEST_CANCELLED&&
       rc!=PNNEST_NO_SPACE&&rc!=PNNEST_NO_MEMORY&&rc!=PNNEST_LIMIT&&c->stage)c->faulted=1;
    c->result=rc;c->busy=0;return rc;
}
static int source_hash(struct pnnest_cm24_copy*c,const struct pnnest_cm24_source*source,const char*name,uint32_t bytes){
    c->copied=0;struct sha hash;start(&hash);int rc=0;uint32_t got;
    while(!rc&&c->copied<bytes){
        rc=source->lease(source->owner);if(rc)break;
        rc=source->poll(source->owner);if(rc)break;
        uint32_t count=bytes-c->copied;if(count>PNNEST_BUFFER_BYTES)count=PNNEST_BUFFER_BYTES;
        rc=source->read(source->owner,name,c->copied,c->buffer,count,&got);if(rc)break;
        rc=source->lease(source->owner);if(rc)break;
        if(got!=count){rc=PNNEST_CONFLICT;break;}update(&hash,c->buffer,count);c->copied+=count;
    }
    if(!rc){rc=source->lease(source->owner);if(!rc)rc=source->read(source->owner,name,bytes,c->buffer,1,&got);
        if(!rc)rc=source->lease(source->owner);
        if(!rc&&got)rc=PNNEST_CONFLICT;}
    if(!rc)finish(&hash,c->digest);
    return rc;
}
int pnnest_cm24_read_digest(struct pnnest_cm24_copy*c,const struct cm24_file_api*api,
    const struct pnnest_cm24_source*source,const char*path,uint32_t bytes){
    if(!c||!source||!source->poll||!source->lease||!path||bytes>PNNEST_MAX_FILE_BYTES||c->busy||c->faulted)return PNNEST_INVALID;
    if(api){if(path[0]!='/'||!pnnest_path_valid(path+1)||length(path)>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_INVALID;}
    else if(!source->read||!pnnest_path_valid(path))return PNNEST_INVALID;
    c->busy=1;c->descriptor=-1;
    int rc=api?observe(c,api,source,path,bytes,2):source_hash(c,source,path,bytes);
    if(rc==PNNEST_IO||rc==PNNEST_CORRUPT||rc==PNNEST_BUSY)c->faulted=1;
    c->busy=0;c->result=rc;return rc;
}
int pnnest_cm24_compare_inbound(struct pnnest_cm24_copy*c,const struct cm24_file_api*api,
    const struct pnnest_cm24_source*source,const char*docs,const char*name,uint32_t bytes){
    uint32_t root,n=length(name);
    if(!c||!api||!source||!source->read||!source->poll||!source->lease||!directory(docs,&root)||
       !pnnest_path_valid(name)||bytes>PNNEST_MAX_FILE_BYTES||root+1+n>CM24_CANONICAL_PATH_MAX_BYTES||c->busy||c->faulted)return PNNEST_INVALID;
    for(uint32_t i=0;i<n;i++)if(name[i]=='/')return PNNEST_INVALID;
    copy(c->target,docs,root);if(root!=1)c->target[root++]='/';copy(c->target+root,name,n+1);
    c->busy=1;c->descriptor=-1;int rc=source_hash(c,source,name,bytes);
    if(!rc)rc=observe(c,api,source,c->target,bytes,1);
    if(rc==PNNEST_IO||rc==PNNEST_CORRUPT||rc==PNNEST_BUSY)c->faulted=1;
    c->busy=0;c->result=rc;return rc;
}

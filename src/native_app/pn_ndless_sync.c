/* SPDX-License-Identifier: MIT */
#include "pn_ndless_sync.h"
#include "pn_ndless_resource.h"
#include "../nest/pn_nest.h"
#include "../nest/pn_nest_sha256.h"
static int same(const void*a,const void*b,uint32_t n){const uint8_t*p=a,*q=b;while(n--)if(*p++!=*q++)return 0;return 1;}
static int path(char out[256],const char*dir,const char*name){
    uint32_t n=0,m=0;while(n<256&&dir[n])n++;while(m<256&&name[m])m++;
    if(!n||n==256||dir[0]!='/'||dir[n-1]=='/'||n+1+m>CM24_CANONICAL_PATH_MAX_BYTES)return PNNEST_INVALID;
    for(uint32_t i=0;i<n;i++)out[i]=dir[i];
    out[n++]='/';
    for(uint32_t i=0;i<=m;i++)out[n+i]=name[i];
    return 0;
}
static int stream(const struct pnnd_sync_api*a,void*owner,uint8_t*buf,
                  const struct pnsv_fingerprint*expected,int32_t fd){
#ifdef PNND_EMBEDDED_ADDRESS
    /* The paired provider verifies the original file in bounded spans.
     * A copy is needed only on install or repair. Read the paired image
     * instead of re-opening the host. The staged file is independently
     * read back and checked before publication. */
    uint32_t got=0;
    for(uint32_t at=0;at<expected->bytes;){
        int rc=a->poll(owner);if(rc)return rc;
        if(fd<0){
            rc=a->read(owner,at,buf,0,&got);if(rc)return rc;
            at+=PNND_VERIFY_SPAN;
            if(at>=expected->bytes&&
               (got!=32||!same(buf,expected->sha256,32)))return PNNEST_CONFLICT;
        }else{
            uint32_t n=expected->bytes-at;if(n>4096)n=4096;
            const uint8_t *p=(const uint8_t *)(uintptr_t)PNND_EMBEDDED_ADDRESS;
            if(a->files->write(fd,p+at,n)!=(int32_t)n||a->lease(owner))return PNNEST_IO;
            at+=n;
        }
    }
    return 0;
#else
    struct sha hash;uint8_t digest[32];uint32_t done=0,got=0;start(&hash);int rc=0;
    while(!rc&&done<expected->bytes){
        rc=a->poll(owner);if(rc)break;rc=a->lease(owner);if(rc)break;
        uint32_t n=expected->bytes-done;if(n>1024)n=1024;
#ifdef PNND_CX_RESOURCE
        if(expected->bytes!=PNND_RESOURCE_BYTES)return PNNEST_INVALID;
        uint8_t *staged=(uint8_t *)(uintptr_t)PNND_CX_RESOURCE+done;
        if(fd>=0){
            /* Reuse only bytes verified during this lease. The ordinary
             * publisher independently observes its own file before rename. */
            if(a->files->write(fd,staged,n)!=(int32_t)n||a->lease(owner))return PNNEST_IO;
            done+=n;continue;
        }
#endif
        rc=a->read(owner,done,buf,n,&got);if(rc)break;
        if(a->lease(owner))return PNNEST_IO;
        if(got!=n)return PNNEST_CONFLICT;
#ifdef PNND_CX_RESOURCE
        for(uint32_t i=0;i<n;i++)staged[i]=buf[i];
        update(&hash,staged,n);
#else
        update(&hash,buf,n);
        if(fd>=0){int32_t written=a->files->write(fd,buf,n);
            if(a->lease(owner)||written!=(int32_t)n)return PNNEST_IO;}
#endif
        done+=n;
    }
#ifdef PNND_CX_RESOURCE
    if(fd>=0)return rc;
#endif
    if(!rc){rc=a->read(owner,done,buf,1,&got);if(!rc&&(got||a->lease(owner)))rc=PNNEST_IO;}
    if(rc)return rc;
    finish(&hash,digest);
    return same(digest,expected->sha256,32)?0:PNNEST_CONFLICT;
#endif
}
int pnnd_sync_resource(const struct pnnd_sync_api*a,void*owner,const char*dir,uint8_t*buf,
                       const struct pnsv_fingerprint*expected){
    if(!a||!a->files||!a->read||!a->poll||!a->lease||!a->prepare||!a->sync||!buf||
       !expected||!expected->bytes||expected->bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_INVALID;
    int rc=stream(a,owner,buf,expected,-1);if(rc)return rc;
    char name[256];rc=path(name,dir,PNND_RESOURCE_NAME);if(rc)return rc;
    struct cm24_file_owner files;
    if(cm24_file_owner_init(&files,a->files,dir,a->sync,owner))return PNNEST_INVALID;
    rc=a->poll(owner);if(rc)return rc;
    rc=pnsv_recover(&cm24_file_io,&files,PNSV_INTENT_NAME);
    if(a->lease(owner)||(rc!=PNSV_OK&&rc!=PNSV_ABSENT))return PNNEST_IO;
    struct cm24_nuc_stat st;int32_t result=a->files->stat(name,&st);
    if(a->lease(owner))return PNNEST_IO;
    if(result){int32_t*e=a->files->errno_addr();if(result!=-1||!e||*e!=2)return PNNEST_IO;}
    else if((st.mode&0xf000u)!=0x8000u)return PNNEST_CONFLICT;
    struct pnsv_fingerprint actual;
    if(!result){rc=cm24_file_observe(&files,PNND_RESOURCE_NAME,&actual);
        if(a->lease(owner)||rc)return PNNEST_IO;
        if(same(&actual,expected,sizeof(actual)))return PNNEST_OK;}
    rc=a->prepare(owner,dir);if(rc)return rc;
    if(a->lease(owner))return PNNEST_IO;
    rc=path(name,dir,PNND_RESOURCE_NAME PNSV_TEMP_SUFFIX);if(rc)return rc;
    rc=a->poll(owner);if(rc)return rc;
    int32_t fd=a->files->open(name,0x32u,0600u);
    if(a->lease(owner))return PNNEST_IO;
    if(fd<0){int32_t*e=a->files->errno_addr();return e&&*e==17?PNNEST_CONFLICT:PNNEST_IO;}
    rc=stream(a,owner,buf,expected,fd);
    if(a->lease(owner))return PNNEST_IO;
    result=a->files->close(fd);
    if(a->lease(owner)||result)return PNNEST_IO;
    if(rc)return rc;
    rc=cm24_file_observe(&files,name,&actual);
    if(a->lease(owner)||rc)return PNNEST_IO;
    if(!same(&actual,expected,sizeof(actual)))return PNNEST_CORRUPT;
    rc=a->poll(owner);if(rc)return rc;
    rc=pnsv_publish(&cm24_file_io,&files,PNSV_INTENT_NAME,PNND_RESOURCE_NAME);
    /* A publisher failure may follow a rename. It is not an optional-file
     * miss; retain evidence and let the existing terminal policy run. */
    if(a->lease(owner)||rc)return PNNEST_IO;
    return PNNEST_OK;
}

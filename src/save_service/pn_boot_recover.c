/* SPDX-License-Identifier: MIT */
#include "pn_boot_recover.h"
static void zero(void *v,uint32_t n){uint8_t *p=v;while(n--)*p++=0;}
static uint32_t length(const char *s){for(uint32_t n=0;n<PNSV_PATH_BYTES;n++)if(!s[n])return n;return PNSV_PATH_BYTES;}
static void copy(char *d,const char *s,uint32_t n){while(n--)*d++=*s++;}
static int compare(const char *a,const char *b){
    for(uint32_t n=0;n<PNSV_PATH_BYTES;n++){
        uint8_t x=(uint8_t)a[n],y=(uint8_t)b[n];
        if(x!=y)return x<y?-1:1;
        if(!x)return 0;
    }
    return 0;
}
static int suffix(const char *s,uint32_t n,const char *end,uint32_t bytes){
    if(n<bytes)return 0;
    for(uint32_t i=0;i<bytes;i++)if(s[n-bytes+i]!=end[i])return 0;
    return 1;
}
static int name_ok(const char *s,uint32_t n){
    if(!n||n>=PNSV_PATH_BYTES)return 0;
    for(uint32_t i=0;i<n;i++)if((uint8_t)s[i]<32||s[i]==127||s[i]=='/'||s[i]=='\\'||s[i]==':')return 0;
    return 1;
}
static int fail(struct pnbr_walk *w,int result,int status){w->result=result;w->callback_status=status;return result;}

static int walk_root(const struct pnbr_api *api,void *owner,struct pnbr_walk *w,struct pnbr_pending *pending){
    if(!api||!api->recover||!api->first||!api->next||!api->close||!w)return PNBR_ARGUMENT;
    if(pending)zero(pending,sizeof(*pending));
    zero(w,sizeof(*w));w->path[0]='/';w->lengths[0]=1;
    uint32_t entering=1;
    for(;;){
        if(entering){
            if(w->directories>=PNBR_DIRECTORY_LIMIT)return fail(w,PNBR_LIMIT,0);
            w->directories++;
            int rc=api->recover(owner,w->path);w->callback_status=rc;
            if(rc==PNSV_OK)w->recovered++;
            else if(rc==PNSV_ABSENT)w->absent++;
            else return fail(w,PNBR_RECOVERY,rc);
            w->after[0]=0;
        }
        w->best[0]=0;zero(&w->entry,sizeof(w->entry));w->scans++;
        int rc=api->first(owner,w->path,&w->entry);w->callback_status=rc;
        if(rc!=PNBR_ENTRY&&rc!=PNBR_END)return fail(w,PNBR_DIRECTORY,rc);
        w->iterator_open=rc==PNBR_ENTRY;
        while(rc==PNBR_ENTRY){
            if(w->entries>=PNBR_ENTRY_LIMIT)return fail(w,PNBR_LIMIT,0);
            w->entries++;uint32_t n=length(w->entry.name),a=w->entry.attributes;
            if(!name_ok(w->entry.name,n))return fail(w,PNBR_NAME,0);
            uint32_t dot=n==1&&w->entry.name[0]=='.';
            uint32_t dotdot=n==2&&w->entry.name[0]=='.'&&w->entry.name[1]=='.';
            if(dot||dotdot){if(!(a&0x10u))return fail(w,PNBR_NAME,0);}
            else if(a&0x08u){/* Native volume label; never a child path. */}
            else if(a&0x10u){
                if(compare(w->entry.name,w->after)>0&&(!w->best[0]||compare(w->entry.name,w->best)<0))
                    copy(w->best,w->entry.name,n+1);
            }else if(suffix(w->entry.name,n,PNSV_TEMP_SUFFIX,sizeof(PNSV_TEMP_SUFFIX)-1)&&pending){
                uint32_t target=n-(sizeof(PNSV_TEMP_SUFFIX)-1),p=w->lengths[w->depth],prefix=p+(p!=1);
                /* Only names the publisher could reserve are recoverable
                 * candidates. Keep legacy/foreign ambiguous names fatal. */
                if(!target||prefix+n>253u||
                   suffix(w->entry.name,target,PNSV_TEMP_SUFFIX,sizeof(PNSV_TEMP_SUFFIX)-1)||
                   suffix(w->entry.name,target,PNSV_BACKUP_SUFFIX,sizeof(PNSV_BACKUP_SUFFIX)-1)||
                   (target==sizeof(PNSV_INTENT_NAME)-1&&
                    suffix(w->entry.name,target,PNSV_INTENT_NAME,sizeof(PNSV_INTENT_NAME)-1)))
                    {w->orphans++;return fail(w,PNBR_ORPHAN,0);}
                if(entering){
                    if(!pending->files){
                        copy(pending->first,w->path,p);if(p!=1)pending->first[p]='/';
                        copy(pending->first+prefix,w->entry.name,n+1);
                    }
                    pending->files++;w->orphans++;
                }
            }else if(compare(w->entry.name,PNSV_INTENT_NAME)==0||
                     suffix(w->entry.name,n,PNSV_TEMP_SUFFIX,sizeof(PNSV_TEMP_SUFFIX)-1)||
                     suffix(w->entry.name,n,PNSV_BACKUP_SUFFIX,sizeof(PNSV_BACKUP_SUFFIX)-1)){
                w->orphans++;return fail(w,PNBR_ORPHAN,0);
            }
            zero(&w->entry,sizeof(w->entry));rc=api->next(owner,&w->entry);w->callback_status=rc;
            if(rc!=PNBR_ENTRY&&rc!=PNBR_END)return fail(w,PNBR_DIRECTORY,rc);
        }
        if(w->iterator_open){
            rc=api->close(owner);w->callback_status=rc;
            if(rc)return fail(w,PNBR_DIRECTORY,rc);
            w->iterator_open=0;w->closed++;
        }
        if(w->best[0]){
            uint32_t n=w->lengths[w->depth],prefix=n+(n!=1),child=length(w->best);
            if(w->depth+1>=PNBR_DEPTH||prefix+child>=PNSV_PATH_BYTES)return fail(w,PNBR_LIMIT,0);
            if(n!=1)w->path[n]='/';
            copy(w->path+prefix,w->best,child+1);
            w->depth++;w->lengths[w->depth]=(uint16_t)(prefix+child);
            if(w->depth>w->max_depth)w->max_depth=w->depth;
            entering=1;
        }else{
            if(!w->depth){
                w->finished=1;w->result=pending&&pending->files?PNBR_PENDING_SAVE:PNBR_OK;return w->result;
            }
            uint32_t parent=w->lengths[w->depth-1],prefix=parent+(parent!=1);
            uint32_t child=w->lengths[w->depth]-prefix;
            copy(w->after,w->path+prefix,child+1);w->path[parent]=0;w->depth--;entering=0;
        }
    }
}
int pnbr_walk_root(const struct pnbr_api *api,void *owner,struct pnbr_walk *w){
    return walk_root(api,owner,w,0);
}
int pnbr_walk_root_pending(const struct pnbr_api *api,void *owner,struct pnbr_walk *w,struct pnbr_pending *pending){
    if(!pending)return PNBR_ARGUMENT;
    return walk_root(api,owner,w,pending);
}

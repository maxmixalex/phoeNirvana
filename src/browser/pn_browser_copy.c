/* SPDX-License-Identifier: MIT
 * A metadata-only file clipboard. Payload size never controls an allocation.
 * Native foreground serialization and the namespace lease are preconditions;
 * this engine does not synthesize ownership or authorize cross-volume deletes.
 */
#include "pn_browser_copy.h"
#include "../nest/pn_nest_sha256.h"

static uint32_t length(const char *s){uint32_t n=0;if(!s)return PNBC_PATH;while(n<PNBC_PATH&&s[n])++n;return n;}
static void copy(void *a,const void *b,uint32_t n){uint8_t*p=a;const uint8_t*q=b;while(n--)*p++=*q++;}
static int equal(const void*a,const void*b,uint32_t n){const uint8_t*p=a,*q=b;while(n--)if(*p++!=*q++)return 0;return 1;}
static int identity(const struct pnbc_stat*a,const struct pnbc_stat*b){
    return a->kind==b->kind&&a->dev==b->dev&&a->ino==b->ino&&a->mode==b->mode&&
        a->bytes==b->bytes&&a->mtime==b->mtime&&a->ctime==b->ctime;
}
int pnbc_path(const char*s,int absolute){
    uint32_t n=length(s),begin=absolute?1u:0u;
    if(!n||n>253u||(absolute&&s[0]!='/')||(!absolute&&s[0]=='/'))return 0;
    if(absolute&&n==1)return 1;
    for(uint32_t i=begin;i<=n;i++){
        if(i==n||s[i]=='/'){
            uint32_t k=i-begin;
            if(!k||(k==1&&s[begin]=='.')||(k==2&&s[begin]=='.'&&s[begin+1]=='.')||
               s[i-1]=='.'||s[i-1]==' ')return 0;
            /* Internal transaction files are never admitted through this UI. */
            if(k>=3&&s[begin]=='.'&&s[begin+1]=='p'&&s[begin+2]=='n')return 0;
            if(k>=6&&s[begin]=='.'&&s[begin+1]=='p'&&s[begin+2]=='h'&&s[begin+3]=='o'&&s[begin+4]=='e'&&s[begin+5]=='-')return 0;
            begin=i+1;
        }else if((uint8_t)s[i]<32u||(uint8_t)s[i]==127u||s[i]=='\\'||s[i]==':'||s[i]=='*'||s[i]=='?')return 0;
    }
    /* Strict UTF-8, without Unicode normalization or lossy path conversion. */
    for(uint32_t i=0;i<n;){
        uint32_t c=(uint8_t)s[i++],more,min;
        if(c<128)continue;
        if(c>=0xc2&&c<=0xdf){more=1;min=0x80;c&=31;}
        else if(c>=0xe0&&c<=0xef){more=2;min=0x800;c&=15;}
        else if(c>=0xf0&&c<=0xf4){more=3;min=0x10000;c&=7;}
        else return 0;
        if(more>n-i)return 0;
        while(more--){uint32_t d=(uint8_t)s[i++];if((d&0xc0)!=0x80)return 0;c=(c<<6)|(d&63);}
        if(c<min||c>0x10ffff||(c>=0xd800&&c<=0xdfff))return 0;
    }
    return 1;
}
static int joined(char*out,const char*root,const char*leaf){
    uint32_t a=length(root),b=length(leaf);
    if(!a||a==PNBC_PATH||b==PNBC_PATH||a+(a!=1)+b>253u)return PNBC_LIMIT;
    copy(out,root,a);if(a!=1)out[a++]='/';copy(out+a,leaf,b+1);return 0;
}
static int absent(const struct pnbc_api*a,const char*p){struct pnbc_stat s;int rc=a->stat(p,&s);return rc==PNBC_ABSENT?0:rc?rc:PNBC_CONFLICT;}
int pnbc_select(struct pnbc_selection*s,const struct pnbc_api*a,const char*p,uint32_t mode){
    if(!s||!a||!a->stat||!pnbc_path(p,1)||(mode!=PNBC_COPY&&mode!=PNBC_CUT)||s->generation==UINT32_MAX)return PNBC_INVALID;
    struct pnbc_stat st;int rc=a->stat(p,&st);if(rc)return rc;
    if(st.kind!=PNBC_FILE&&st.kind!=PNBC_DIRECTORY)return PNBC_INVALID;
    copy(s->source,p,length(p)+1);s->identity=st;s->mode=mode;++s->generation;return 0;
}
static int target_safe(struct pnbc_selection*s,struct pnbc_work*w,const struct pnbc_api*a,const char*parent){
    struct pnbc_stat st;uint32_t n=length(parent);copy(w->other,parent,n+1);
    int rc=a->stat(parent,&st);if(rc)return rc;
    if(st.kind!=PNBC_DIRECTORY)return PNBC_INVALID;
    if(st.dev!=s->identity.dev)return PNBC_INVALID;
    /* Check actual ancestor identities as well as spelling. This catches
     * filesystem case aliases without guessing its Unicode case rules. */
    if(s->identity.kind==PNBC_DIRECTORY){
        for(;;){
            rc=a->stat(w->other,&st);if(rc)return rc;
            if(st.dev==s->identity.dev&&st.ino==s->identity.ino)return PNBC_INVALID;
            if(n==1)break;
            while(n>1&&w->other[n-1]!='/')--n;
            if(n>1)--n;w->other[n]=0;
        }
    }
    const char*leaf=s->source;for(uint32_t i=0;s->source[i];i++)if(s->source[i]=='/')leaf=s->source+i+1;
    rc=joined(w->target,parent,leaf);return rc?rc:absent(a,w->target);
}
static int tree_walk(struct pnbc_work*w,const struct pnbc_api*a,const char*root,
                     int (*visit)(struct pnbc_work*,const struct pnbc_api*,const char*,const struct pnbc_stat*),uint32_t limit){
    struct pnbc_stat st;int rc=a->stat(root,&st);if(rc)return rc;
    copy(w->path,root,length(root)+1);rc=visit(w,a,w->path,&st);if(rc||st.kind==PNBC_FILE)return rc;
    if(st.kind!=PNBC_DIRECTORY)return PNBC_INVALID;
    uint32_t depth=0,seen=1;w->path_length[0]=length(root);w->next_index[0]=0;
    for(;;){
        if((rc=a->poll()))return rc;
        w->path[w->path_length[depth]]=0;
        rc=a->next(w->path,w->next_index[depth]++,w->leaf,&st);
        if(rc==PNBC_ABSENT){if(!depth)return 0;--depth;continue;}
        if(rc)return rc;
        if((w->leaf[0]=='.'&&!w->leaf[1])||(w->leaf[0]=='.'&&w->leaf[1]=='.'&&!w->leaf[2]))continue;
        if(!pnbc_path(w->leaf,0))return PNBC_INVALID;
        for(uint32_t i=0;w->leaf[i];i++)if(w->leaf[i]=='/')return PNBC_INVALID;
        if(++seen>limit)return PNBC_LIMIT;
        uint32_t n=w->path_length[depth],m=length(w->leaf);
        if(n+1+m>253u)return PNBC_LIMIT;
        w->path[n++]='/';copy(w->path+n,w->leaf,m+1);
        rc=visit(w,a,w->path,&st);if(rc)return rc;
        if(st.kind==PNBC_DIRECTORY){if(depth+1==PNBC_DEPTH)return PNBC_LIMIT;
            ++depth;w->path_length[depth]=n+m;w->next_index[depth]=0;}
        else if(st.kind!=PNBC_FILE)return PNBC_INVALID;
    }
}
static int count(struct pnbc_work*w,const struct pnbc_api*a,const char*p,const struct pnbc_stat*s){
    (void)a;(void)p;
    if(s->kind==PNBC_DIRECTORY){++w->directories;return 0;}
    if(s->kind!=PNBC_FILE||s->bytes>UINT32_MAX-w->bytes)return PNBC_LIMIT;
    ++w->files;w->bytes+=s->bytes;return 0;
}
static int hash_file(struct pnbc_work*w,const struct pnbc_api*a,const char*p,const struct pnbc_stat*expected,uint8_t digest[32]){
    struct pnbc_stat before,after;int rc=a->stat(p,&before);if(rc)return rc;
    if(before.kind!=PNBC_FILE||before.bytes!=expected->bytes)return PNBC_CHANGED;
    int32_t fd=a->open(p,0);if(fd<0)return PNBC_IO;
    struct sha h;start(&h);uint32_t done=0;
    while(!rc&&done<before.bytes){
        rc=a->poll();if(rc)break;uint32_t n=before.bytes-done;if(n>PNBC_CHUNK)n=PNBC_CHUNK;
        if(a->read(fd,w->buffer,n)!=(int32_t)n){rc=PNBC_IO;break;}
        update(&h,w->buffer,n);done+=n;
    }
    if(!rc&&a->read(fd,w->buffer,1)!=0)rc=PNBC_CHANGED;
    int closed=a->close(fd);if(closed)return PNBC_IO;if(rc)return rc;
    rc=a->stat(p,&after);if(rc)return rc;if(!identity(&before,&after))return PNBC_CHANGED;
    finish(&h,digest);return 0;
}
/* The two root lengths are local operation parameters, not stored per file. */
static uint32_t source_root_length;
static int duplicate(struct pnbc_work*w,const struct pnbc_api*a,const char*p,const struct pnbc_stat*s){
    uint32_t n=length(w->stage),m=length(p),tail=m-source_root_length;
    if(m<source_root_length||n+tail>253u)return PNBC_LIMIT;
    copy(w->other,w->stage,n);copy(w->other+n,p+source_root_length,tail+1);
    if(s->kind==PNBC_DIRECTORY){int rc=a->mkdir(w->other);
        if(!rc&&m==source_root_length)w->active=2;return rc;}
    if(s->kind!=PNBC_FILE)return PNBC_INVALID;
    struct pnbc_stat before,after;int rc=a->stat(p,&before);if(rc)return rc;
    if(!identity(s,&before))return PNBC_CHANGED;
    int32_t in=a->open(p,0);if(in<0)return PNBC_IO;
    int32_t out=a->open(w->other,1);
    if(out<0){a->close(in);return PNBC_IO;}
    if(m==source_root_length)w->active=2;
    uint32_t done=0;struct sha h;uint8_t expected[32],actual[32];start(&h);
    while(!rc&&done<s->bytes){
        rc=a->poll();if(rc)break;uint32_t k=s->bytes-done;if(k>PNBC_CHUNK)k=PNBC_CHUNK;
        if(a->read(in,w->buffer,k)!=(int32_t)k){rc=PNBC_IO;break;}
        update(&h,w->buffer,k);
        if(a->write(out,w->buffer,k)!=(int32_t)k){rc=PNBC_IO;break;}
        done+=k;w->copied+=k;
    }
    if(!rc&&a->read(in,w->buffer,1)!=0)rc=PNBC_CHANGED;
    int c1=a->close(out),c2=a->close(in);if(c1||c2)return PNBC_IO;if(rc)return rc;
    rc=a->stat(p,&after);if(rc)return rc;if(!identity(&before,&after))return PNBC_CHANGED;
    finish(&h,expected);rc=hash_file(w,a,w->other,s,actual);if(rc)return rc;
    return equal(expected,actual,32)?0:PNBC_IO;
}
static int discard_created_stage(struct pnbc_work*w,const struct pnbc_api*a){
    /* An absent name, a previous serial, or a cold leftover is not ownership.
     * Only this still-running invocation can carry active=2. The native
     * adapter additionally checks the actual lease and uncertainty latch. */
    if(w->active!=2||w->published)return PNBC_INVALID;
    int rc=a->cleanup_ready();if(rc)return rc;
    struct pnbc_stat st;rc=a->stat(w->stage,&st);if(rc)return rc;
    if(st.kind==PNBC_FILE)return a->remove(w->stage,PNBC_FILE);
    if(st.kind!=PNBC_DIRECTORY)return PNBC_INVALID;
    copy(w->path,w->stage,length(w->stage)+1);
    uint32_t depth=0,seen=1;w->path_length[0]=length(w->stage);w->next_index[0]=0;
    for(;;){
        if((rc=a->poll()))return rc;
        w->path[w->path_length[depth]]=0;
        rc=a->next(w->path,w->next_index[depth],w->leaf,&st);
        if(rc==PNBC_ABSENT){
            rc=a->remove(w->path,PNBC_DIRECTORY);if(rc||!depth)return rc;
            --depth;w->next_index[depth]=0;continue;
        }
        if(rc)return rc;
        if((w->leaf[0]=='.'&&!w->leaf[1])||(w->leaf[0]=='.'&&w->leaf[1]=='.'&&!w->leaf[2])){
            if(++w->next_index[depth]>2u)return PNBC_INVALID;continue;
        }
        if(!pnbc_path(w->leaf,0))return PNBC_INVALID;
        for(uint32_t i=0;w->leaf[i];i++)if(w->leaf[i]=='/')return PNBC_INVALID;
        if(++seen>PNBC_ENTRIES)return PNBC_LIMIT;
        uint32_t n=w->path_length[depth],m=length(w->leaf);
        if(n+1+m>253u)return PNBC_LIMIT;
        w->path[n++]='/';copy(w->path+n,w->leaf,m+1);
        if(st.kind==PNBC_DIRECTORY){
            if(depth+1==PNBC_DEPTH)return PNBC_LIMIT;
            ++depth;w->path_length[depth]=n+m;w->next_index[depth]=0;
        }else if(st.kind==PNBC_FILE){
            rc=a->remove(w->path,PNBC_FILE);if(rc)return rc;
            /* Deletion changes ordinals; scan from the beginning again. */
            w->next_index[depth]=0;
        }else return PNBC_INVALID;
    }
}
int pnbc_paste(struct pnbc_selection*s,struct pnbc_work*w,const struct pnbc_api*a,const char*parent){
    if(!s||!w||!a||!a->stat||!a->next||!a->open||!a->read||!a->write||!a->close||
       !a->mkdir||!a->rename||!a->sync||!a->poll||!a->space||!a->cleanup_ready||!a->remove||!pnbc_path(parent,1)||
       !pnbc_path(s->source,1)||(s->mode!=PNBC_COPY&&s->mode!=PNBC_CUT))return PNBC_INVALID;
    if(w->active)return PNBC_BUSY;w->active=1;w->published=w->files=w->directories=w->bytes=w->copied=0;
    struct pnbc_stat before,after;int rc=a->poll();
    if(!rc)rc=a->stat(s->source,&before);
    if(!rc&&!identity(&s->identity,&before))rc=PNBC_CHANGED;
    if(!rc)rc=target_safe(s,w,a,parent);
    if(!rc&&s->mode==PNBC_CUT){
        rc=a->space(0,0,1);if(!rc)rc=a->sync();if(!rc)rc=a->poll();
        if(!rc)rc=absent(a,w->target);
        if(!rc)rc=a->rename(s->source,w->target);
        if(!rc){w->published=1;rc=a->sync();}
        if(!rc)rc=a->stat(w->target,&after);
        if(!rc&&(after.kind!=before.kind||after.dev!=before.dev||after.mode!=before.mode||
           (before.kind==PNBC_FILE&&after.bytes!=before.bytes)))rc=PNBC_IO;
        if(!rc&&absent(a,s->source))rc=PNBC_IO;
        if(!rc)s->mode=0;
    }else if(!rc){
        source_root_length=length(s->source);
        rc=tree_walk(w,a,s->source,count,PNBC_ENTRIES);
        if(!rc)rc=a->space(w->bytes,w->files,w->directories);
        if(!rc){
            /* Serial reuse never authorizes cleanup or replacement. Only a
             * successful exclusive create in this call can authorize cleanup. */
            static const char hex[]="0123456789abcdef";char name[32]=".phoe-copy-00000000";
            uint32_t tries=0;
            do{
                if(w->serial==UINT32_MAX){rc=PNBC_LIMIT;break;}
                uint32_t v=++w->serial;
                for(uint32_t i=0;i<8;i++)name[11+i]=hex[(v>>(28u-4u*i))&15u];
                rc=joined(w->stage,parent,name);if(rc)break;rc=absent(a,w->stage);
            }while(rc==PNBC_CONFLICT&&++tries<32);
        }
        if(!rc)rc=tree_walk(w,a,s->source,duplicate,PNBC_ENTRIES);
        if(!rc)rc=a->sync();
        if(!rc)rc=a->poll();
        if(!rc)rc=absent(a,w->target);
        if(!rc)rc=a->rename(w->stage,w->target);
        if(!rc){w->published=1;rc=a->sync();}
        if(!rc)rc=a->stat(w->target,&after);
        if(!rc&&(after.kind!=before.kind||after.dev!=before.dev||
           (before.kind==PNBC_FILE&&after.bytes!=before.bytes)))rc=PNBC_IO;
    }
    if(rc&&w->active==2&&!w->published){
        int cleanup=discard_created_stage(w,a);
        if(!cleanup)(void)a->sync(); /* Native uncertainty still stops release. */
    }
    w->result=rc;w->active=0;return rc;
}

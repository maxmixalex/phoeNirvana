/* SPDX-License-Identifier: MIT */
#include "pn_nest_stock31.h"
#include "pn_nest_capacity.h"
#include "pn_nest_utf8.h"
static void copy(void *d,const void *s,uint32_t n){uint8_t *x=d;const uint8_t *y=s;while(n--)*x++=*y++;}
static int equal(const void *a,const void *b,uint32_t n){const uint8_t*x=a,*y=b;uint32_t d=0;while(n--)d|=*x++^*y++;return !d;}
static uint32_t length(const char*s){if(s)for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}
static int leaf(const char*s){uint32_t n=length(s);if(!n||n>128||!pnnest_path_valid(s)||s[n-1]=='.'||s[n-1]==' ')return 0;for(uint32_t i=0;i<n;i++)if(s[i]=='/'||s[i]=='\\')return 0;return 1;}
static int root_ok(const char*s){
 uint32_t n=length(s),start=3;
 if(n<5||n>116||s[0]!='A'||s[1]!=':'||s[2]!='\\'||s[n-1]!='\\')return 0;
 for(uint32_t i=3;i<n;i++)if(s[i]=='\\'){
  uint32_t m=i-start;
  if(!m||s[i-1]=='.'||s[i-1]==' '||(m==1&&s[start]=='.')||
     (m==2&&s[start]=='.'&&s[start+1]=='.')||!pnnest_utf8_component(s+start,m))return 0;
  start=i+1;
 }
 return 1;
}
static int held(struct pnns_context*c){return c&&c->api&&c->epoch&&c->lease&&!c->lease(c->owner,c->epoch);}
static int native_ok(struct pnns_context*c,int32_t v){c->native_status=v;return held(c);}
static void hex8(char*p,uint32_t v){static const char h[]="0123456789abcdef";for(unsigned i=0;i<8;i++)p[i]=h[(v>>(28-4*i))&15];}
static int file_active(const struct pnns_context*c){return c->fd>=0||c->state==PNNS_WRITING||c->state==PNNS_VERIFYING||c->state==PNNS_SEALED||c->state==PNNS_PUBLISHED_VERIFY;}
int pnns_blocks_storage(const struct pnns_context*c){return c&&c->api&&(file_active(c)||c->tree_active||c->cursor_live);}
int pnns_select_root(struct pnns_context*c,const char*root){
 if(!held(c)||c->busy||pnns_blocks_storage(c)||c->durable)return PNNEST_BUSY;
 if(c->state==PNNS_FAULT)return PNNEST_IO;
 if(!root_ok(root))return PNNEST_INVALID;
 copy(c->root,root,length(root)+1);return 0;
}
static int close_once(struct pnns_context*c){
 if(c->fd<0)return PNNEST_OK;
 if(c->close_attempted||!held(c))return PNNEST_IO;
 c->close_attempted=1;
 int32_t v=c->api->close(c->fd);c->native_status=v;
 if(v||!held(c))return PNNEST_IO;
 c->fd=-1;return PNNEST_OK;
}
static int fail(struct pnns_context*c,int result){
 c->state=PNNS_FAULT;
 /* Never issue a close after the actual lease has been lost. */
 if(c->fd>=0&&!c->close_attempted&&held(c))(void)close_once(c);
 return result;
}
static int relative_target(char*out,const char*base,const char*name){
 uint32_t n=length(base),m=length(name);if(!pnnest_path_valid(name)||n+m>=256)return PNNEST_INVALID;
 copy(out,base,n);for(uint32_t i=0;i<=m;i++)out[n+i]=name[i]=='/'?'\\':name[i];return PNNEST_OK;
}
static int temporary_name(struct pnns_context*c,char*out,const char*parent){
 uint32_t n=length(parent);if(n+30>256||c->serial==UINT32_MAX)return PNNEST_LIMIT;
 copy(out,parent,n);copy(out+n,".pnnest-",8);hex8(out+n+8,c->epoch);out[n+16]='-';hex8(out+n+17,++c->serial);copy(out+n+25,".tmp",5);return PNNEST_OK;
}
static int target_absent(struct pnns_context*c,const char*path){
 if(!c->api->attributes)return PNNEST_UNSUPPORTED;
 if(!held(c))return fail(c,PNNEST_BUSY);
 uint8_t attribute=0;int32_t v=c->api->attributes(&attribute,path);
 if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_ABSENT)return PNNEST_OK;
 if(v)return fail(c,PNNEST_IO);
 return PNNEST_CONFLICT;
}
static int capacity(struct pnns_context*c,uint32_t bytes,uint32_t files,uint32_t directories){
 if(!c->api->capacity)return PNNEST_UNSUPPORTED;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int v=c->api->capacity(c->root,bytes,files,directories);
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(v==PNNEST_IO||v==PNNEST_CORRUPT)return fail(c,v);
 return v;
}
static int transaction(struct pnns_context*c,uint32_t phase,const char*name,uint32_t kind,uint32_t bytes,uint32_t entries,const uint8_t*digest){
 if(!c->api->transaction)return 0;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int rc=c->api->transaction(phase,name,kind,bytes,entries,digest);
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(rc==PNNEST_PENDING_DURABILITY){c->state=PNNS_PENDING;c->durable=0;}
 if(rc==PNNEST_IO||rc==PNNEST_CORRUPT)return fail(c,rc);
 return rc;
}
static int tree_begin(struct pnns_context*c,const char*name,uint32_t entries,uint32_t bytes,uint32_t files,int reopening){
 if(pnns_blocks_storage(c))return PNNEST_BUSY;
 if(!c->api->mkdir||!leaf(name)||entries>127||files>entries||bytes>PNNEST_MAX_FILE_BYTES||(!files&&bytes))return PNNEST_INVALID;
 if(c->durable)return PNNEST_BUSY;
 int r=transaction(c,reopening?PNNJ_INSPECT:PNNJ_PROBE,name,PNNEST_DIRECTORY,bytes,entries+1,0);
 if(reopening){if(r!=PNNEST_PENDING_DURABILITY)return r?r:PNNEST_CONFLICT;}else if(r)return r;
 r=relative_target(c->tree_target,c->root,name);if(r)return r;c->recovery=0;
 if(reopening){
  uint8_t attr=0;int32_t v=c->api->attributes(&attr,c->tree_target);
  if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
  if(!v){if((attr&30u)!=16u)return PNNEST_CONFLICT;copy(c->tree_stage,c->tree_target,length(c->tree_target)+1);c->recovery=3;}
  else if(v!=PNNS_ABSENT)return fail(c,PNNEST_IO);
  else{
   r=transaction(c,PNNJ_RESTART_ALLOWED,name,2,bytes,entries+1,0);if(r)return r;c->recovery=2;
  }
 }else{r=target_absent(c,c->tree_target);if(r)return r;}
 if(c->recovery!=3){
  r=capacity(c,bytes,files,entries+1-files);if(r)return r;
  if(!reopening){r=transaction(c,PNNJ_BEGIN,name,PNNEST_DIRECTORY,bytes,entries+1,0);if(r)return r;}
  for(uint32_t attempt=0;;attempt++){
   r=temporary_name(c,c->tree_stage,c->root);if(r)return r;
   if(!held(c))return fail(c,PNNEST_BUSY);
   int32_t v=c->api->mkdir(c->tree_stage);
   if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
   if(!v)break;
   if(v!=PNNS_EXISTS)return fail(c,PNNEST_IO);
   if(!reopening)return PNNEST_CONFLICT;
   if(attempt==15)return PNNEST_LIMIT;
  }
 }
 c->tree_active=1;uint32_t n=length(c->tree_stage);c->tree_stage[n]='\\';c->tree_stage[n+1]=0;
 c->tree_expected=entries;c->tree_completed=c->tree_failed=0;Sha256_Init(&c->tree_digest);c->state=PNNS_IDLE;return PNNEST_OK;
}
static int tree_mkdir(struct pnns_context*c,const char*name){
 if(!c->tree_active||c->tree_failed||file_active(c)||c->tree_completed>=c->tree_expected)return PNNEST_INVALID;
 int r=relative_target(c->target,c->tree_stage,name);if(r)return r;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v;
 if(c->recovery==3){
  uint8_t attr=0;v=c->api->attributes(&attr,c->target);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
  if(v==PNNS_ABSENT||(!v&&(attr&30u)!=16u))return PNNEST_CONFLICT;
  if(v)return fail(c,PNNEST_IO);
 }else{
  v=c->api->mkdir(c->target);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
  if(v==PNNS_EXISTS)return PNNEST_CONFLICT;
  if(v)return fail(c,PNNEST_IO);
 }
 const uint8_t marker=PNNEST_DIRECTORY;Sha256_Update(&c->tree_digest,&marker,1);
 Sha256_Update(&c->tree_digest,(const uint8_t*)name,length(name)+1);
 ++c->tree_completed;return PNNEST_OK;
}
static int tree_publish(struct pnns_context*c){
 if(!c->tree_active||c->tree_failed||file_active(c)||c->cursor_live||c->tree_completed!=c->tree_expected)return PNNEST_INVALID;
 Sha256_Final(&c->tree_digest,c->digest);
 int r=transaction(c,c->recovery==2?PNNJ_RESTART_READY:PNNJ_READY,0,0,0,0,c->digest);if(r)return r;
 if(!held(c))return fail(c,PNNEST_BUSY);
 uint32_t n=length(c->tree_stage);c->tree_stage[n-1]=0;
 int32_t v=c->api->rename(c->tree_stage,c->tree_target);c->tree_stage[n-1]='\\';
 if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_EXISTS){c->state=PNNS_RETAINED;return PNNEST_CONFLICT;}
 if(v)return fail(c,PNNEST_IO);
 uint8_t attr=0;v=c->api->attributes(&attr,c->tree_target);
 if(!native_ok(c,v)||v||!(attr&16u)||(attr&14u))return fail(c,PNNEST_IO);
 r=transaction(c,PNNJ_PUBLISHED,0,0,0,0,c->digest);if(r)return r;
 c->durable=c->api->transaction!=0;
 c->tree_active=c->recovery=0;c->state=PNNS_COMPLETE;return c->durable?0:PNNEST_PENDING_DURABILITY;
}
static int tree_cancel(struct pnns_context*c){
 if(!c->tree_active||c->cursor_live)return PNNEST_INVALID;
 if(close_once(c))return fail(c,PNNEST_IO);
 int r=transaction(c,PNNJ_CANCEL,0,0,0,0,0);if(r&&r!=PNNEST_PENDING_DURABILITY)return r;
 c->tree_active=0;c->tree_failed=1;c->state=PNNS_RETAINED;return PNNEST_CANCELLED;
}
int pnns_bind(struct pnns_context*c,const struct pnns_api*a,const char*root,uint32_t epoch,int(*lease)(void*,uint32_t),void*owner){
 if(!c||!a||!a->open||!a->read||!a->write||!a->seek||!a->flush||!a->close||!a->rename||!epoch||!lease||!root_ok(root)||c->api||c->epoch)return PNNEST_INVALID;
 c->api=a;c->lease=lease;c->owner=owner;c->epoch=epoch;c->fd=-1;c->state=PNNS_IDLE;copy(c->root,root,length(root)+1);return PNNEST_OK;
}
static int tree_adopt(struct pnns_context*c,const uint8_t*digest){
 if(!c->tree_active||c->recovery!=3||c->tree_failed||file_active(c)||c->cursor_live||c->tree_completed!=c->tree_expected)return PNNEST_INVALID;
 int rc=transaction(c,PNNJ_ADOPT,0,PNNEST_DIRECTORY,0,0,digest);if(rc)return rc;
 copy(c->digest,digest,32);c->tree_active=c->recovery=0;c->durable=1;c->state=PNNS_COMPLETE;return 0;
}
static int compare_open(struct pnns_context*c,uint32_t total){
 uint8_t attr=0;if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->attributes(&attr,c->target);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_ABSENT||(!v&&(attr&30u)))return PNNEST_CONFLICT;
 if(v)return fail(c,PNNEST_IO);
 v=c->api->open(0,c->target,0,PNNS_NATIVE_MODE);if(v>=0){c->fd=v;c->close_attempted=0;}
 if(!native_ok(c,v)||v<0)return fail(c,PNNEST_IO);
 v=c->api->seek(c->fd,0,2);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v<0||(uint32_t)v!=total){int rc=close_once(c);return rc?fail(c,rc):PNNEST_CONFLICT;}
 v=c->api->seek(c->fd,0,0);if(!native_ok(c,v)||v)return fail(c,PNNEST_IO);
 c->total=total;c->written=c->verified=0;Sha256_Init(&c->expected);c->state=PNNS_COMPARING;return 0;
}
static int complete(struct pnns_context*c){
 c->state=PNNS_COMPLETE;
 if(c->tree_active){
  ++c->tree_completed;const char*relative=c->target+length(c->tree_stage);
  const uint8_t marker=PNNEST_REGULAR;Sha256_Update(&c->tree_digest,&marker,1);
  Sha256_Update(&c->tree_digest,(const uint8_t*)relative,length(relative)+1);Sha256_Update(&c->tree_digest,c->digest,32);
 }else{c->durable=c->api->transaction!=0;c->recovery=0;}
 return c->durable?0:PNNEST_PENDING_DURABILITY;
}
static int begin(struct pnns_context*c,const char*name,uint32_t total){
 if(file_active(c)||c->cursor_live)return PNNEST_BUSY;
 if(c->state==PNNS_FAULT)return PNNEST_IO;
 if(c->durable)return PNNEST_BUSY;
 if((c->tree_active?(!pnnest_path_valid(name)||c->tree_failed||c->tree_completed>=c->tree_expected):!leaf(name))||total>PNNEST_MAX_FILE_BYTES||c->serial==UINT32_MAX)return PNNEST_INVALID;
 if(!c->tree_active){int r=transaction(c,PNNJ_PROBE,name,PNNEST_REGULAR,total,1,0);if(r)return r;}
 int path_result=relative_target(c->target,c->tree_active?c->tree_stage:c->root,name);if(path_result)return path_result;
 c->total=c->written=c->verified=0;
 if(c->tree_active&&c->recovery==3)return compare_open(c,total);
 if(!c->tree_active)c->recovery=0;
 /* Exact REL attributes translates lower errors individually. Find_First
  * and POSIX stat collapse search errors and cannot establish absence.
  * Exclusive create and no-replace rename remain independent checks. */
 int present=target_absent(c,c->target);
 if(present){if(present==PNNEST_CONFLICT)c->state=PNNS_RETAINED;return present;}
 present=capacity(c,total,1,0);if(present)return present;
 char parent[256];uint32_t n=length(c->target);while(n&&c->target[n-1]!='\\')--n;copy(parent,c->target,n);parent[n]=0;
 path_result=temporary_name(c,c->temporary,parent);if(path_result)return path_result;
 if(!c->tree_active){int r=transaction(c,PNNJ_BEGIN,name,PNNEST_REGULAR,total,1,0);if(r)return r;}
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t fd=c->api->open(0,c->temporary,PNNS_CREATE_EXCLUSIVE,PNNS_NATIVE_MODE);
 if(fd>=0){c->fd=fd;c->close_attempted=0;}
 if(!native_ok(c,fd))return fail(c,PNNEST_BUSY);
 if(fd==PNNS_EXISTS){c->state=PNNS_RETAINED;return PNNEST_CONFLICT;}
 if(fd<0)return fail(c,PNNEST_IO);
 c->total=total;c->written=c->verified=0;Sha256_Init(&c->expected);c->state=PNNS_WRITING;return PNNEST_OK;
}
static int reopen(struct pnns_context*c,const char*name,uint32_t total){
 if(pnns_blocks_storage(c)||c->durable||!c->api->transaction||!leaf(name)||total>PNNEST_MAX_FILE_BYTES)return PNNEST_INVALID;
 int rc=transaction(c,PNNJ_PROBE,name,PNNEST_REGULAR,total,1,0);
 if(rc!=PNNEST_PENDING_DURABILITY)return rc?rc:PNNEST_CONFLICT;
 rc=relative_target(c->target,c->root,name);if(rc)return rc;
 uint8_t attr=0;if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->attributes(&attr,c->target);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_ABSENT){
  /* A new request may restart only a genuinely unpublished phase1/2 copy.
   * Preserve every old temporary; reserve a new name exclusively. READY is
   * authorized only after full new temporary readback, never at this point. */
  rc=transaction(c,PNNJ_RESTART_ALLOWED,0,0,0,0,0);if(rc)return rc;
  rc=capacity(c,total,1,0);if(rc)return rc;
  for(uint32_t attempt=0;attempt<16;attempt++){
   rc=temporary_name(c,c->temporary,c->root);if(rc)return rc;
   if(!held(c))return fail(c,PNNEST_BUSY);
   v=c->api->open(0,c->temporary,PNNS_CREATE_EXCLUSIVE,PNNS_NATIVE_MODE);
   if(v>=0){c->fd=v;c->close_attempted=0;}
   if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
   if(v==PNNS_EXISTS)continue;
   if(v<0)return fail(c,PNNEST_IO);
   c->total=total;c->written=c->verified=0;c->recovery=2;
   Sha256_Init(&c->expected);c->state=PNNS_WRITING;return 0;
  }
  return PNNEST_LIMIT;
 }
 if(v)return fail(c,PNNEST_IO);
 c->recovery=0;return compare_open(c,total);
}
static int write_chunk(struct pnns_context*c,uint32_t offset,const void*data,uint32_t n){
 if((c->state!=PNNS_WRITING&&c->state!=PNNS_COMPARING)||c->fd<0||offset!=c->written||!n||n>1024||n>c->total-c->written)return PNNEST_INVALID;
 if(c->state==PNNS_COMPARING){
  if(!held(c))return fail(c,PNNEST_BUSY);
  int32_t v=c->api->read(c->fd,c->bounce,n);if(!native_ok(c,v)||v!=(int32_t)n)return fail(c,PNNEST_IO);
  if(!equal(c->bounce,data,n))return PNNEST_CONFLICT;
  Sha256_Update(&c->expected,c->bounce,n);c->written+=n;return 0;
 }
 copy(c->bounce,data,n);if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->write(c->fd,c->bounce,n);if(!native_ok(c,v)||v!=(int32_t)n)return fail(c,PNNEST_IO);
 Sha256_Update(&c->expected,c->bounce,n);c->written+=n;return PNNEST_OK;
}
static int verify_chunk(struct pnns_context*c){
 if(c->state==PNNS_COMPARING){
  if(c->written!=c->total||c->fd<0)return PNNEST_INVALID;
  if(!held(c))return fail(c,PNNEST_BUSY);
  int32_t v=c->api->read(c->fd,c->bounce,1);if(!native_ok(c,v)||v)return fail(c,PNNEST_IO);
  Sha256_Final(&c->expected,c->digest);
  if(!c->tree_active){int rc=transaction(c,PNNJ_ADOPT,0,0,0,0,c->digest);if(rc)return rc;}
  if(close_once(c))return fail(c,PNNEST_IO);
  c->verified=c->total;return complete(c);
 }
 if(c->state==PNNS_WRITING){
  if(c->written!=c->total)return PNNEST_INVALID;
  if(!held(c))return fail(c,PNNEST_BUSY);
  int32_t v=c->api->flush(c->fd);if(!native_ok(c,v)||v)return fail(c,PNNEST_IO);
  if(!held(c))return fail(c,PNNEST_BUSY);
  v=c->api->seek(c->fd,0,0);if(!native_ok(c,v)||v)return fail(c,PNNEST_IO);
  Sha256_Final(&c->expected,c->digest);Sha256_Init(&c->actual);c->verified=0;c->state=PNNS_VERIFYING;
 }
 if((c->state!=PNNS_VERIFYING&&c->state!=PNNS_PUBLISHED_VERIFY)||c->fd<0)return PNNEST_INVALID;
 uint32_t n=c->total-c->verified;if(n>1024)n=1024;
 if(n){if(!held(c))return fail(c,PNNEST_BUSY);int32_t v=c->api->read(c->fd,c->bounce,n);if(!native_ok(c,v)||v!=(int32_t)n)return fail(c,PNNEST_IO);Sha256_Update(&c->actual,c->bounce,n);c->verified+=n;}
 if(c->verified<c->total)return PNNEST_OK;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->read(c->fd,c->bounce,1);if(!native_ok(c,v)||v)return fail(c,PNNEST_CORRUPT);
 uint8_t digest[32];Sha256_Final(&c->actual,digest);if(!equal(digest,c->digest,32))return fail(c,PNNEST_CORRUPT);
 if(!c->tree_active){int r=transaction(c,c->state==PNNS_PUBLISHED_VERIFY?PNNJ_PUBLISHED:
   c->recovery==2?PNNJ_RESTART_READY:PNNJ_READY,0,0,0,0,c->digest);if(r)return r;}
 if(c->state==PNNS_PUBLISHED_VERIFY&&c->api->commit_published){
  if(!held(c))return fail(c,PNNEST_BUSY);
  int32_t descriptor=c->fd;
  int32_t v=c->api->commit_published(descriptor);
  if(!native_ok(c,v)||v||c->fd!=descriptor)return fail(c,PNNEST_IO);
 }
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(close_once(c))return fail(c,PNNEST_IO);
 if(c->state==PNNS_PUBLISHED_VERIFY)return complete(c);
 c->state=PNNS_SEALED;return PNNEST_OK;
}
static int publish(struct pnns_context*c){
 if(c->state!=PNNS_SEALED||c->fd>=0)return PNNEST_INVALID;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->rename(c->temporary,c->target);
 if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_EXISTS){c->state=PNNS_RETAINED;return PNNEST_CONFLICT;}
 if(v)return fail(c,PNNEST_IO);
 if(!held(c))return fail(c,PNNEST_BUSY);
 v=c->api->open(0,c->target,0u,PNNS_NATIVE_MODE);if(v>=0){c->fd=v;c->close_attempted=0;}
 if(!native_ok(c,v)||v<0)return fail(c,PNNEST_IO);
 Sha256_Init(&c->actual);c->verified=0;c->state=PNNS_PUBLISHED_VERIFY;return PNNEST_OK;
}
int pnns_request(struct pnns_context*c,struct pnns_request*r){
 if(!c||!r)return PNNEST_INVALID;
 uint32_t op=r->operation,seq=r->sequence,offset=r->offset,n=r->bytes,total=r->total;char name[256];copy(name,r->name,256);
 r->status=PNNEST_INVALID;r->completed=r->verified=r->source_delete_allowed=0;r->native_status=0;r->state=c->state;
 if(!c->api){r->status=PNNEST_UNSUPPORTED;return r->status;}
 if(c->busy||!seq||seq<=c->last_sequence){r->status=PNNEST_BUSY;return r->status;}
 if(!held(c)){c->state=PNNS_FAULT;c->tree_failed=1;r->state=c->state;r->status=PNNEST_BUSY;return r->status;}
 c->busy=1;c->last_sequence=seq;int result=PNNEST_INVALID;
 if(c->state==PNNS_FAULT)result=PNNEST_IO;
 else if(op==PNNS_FINISH&&!n&&!offset&&!total&&c->state==PNNS_COMPLETE&&c->durable){
  result=transaction(c,PNNJ_REMOVED,0,0,0,0,c->digest);
  if(!result)result=transaction(c,PNNJ_FINISH,0,0,0,0,0);
  if(!result){c->durable=c->recovery=0;c->state=PNNS_IDLE;}
 }
 else if(op==PNNS_CAPACITY&&!pnns_blocks_storage(c))result=capacity(c,n,offset,total);
 else if(op==PNNS_TREE_BEGIN||op==PNNS_TREE_REOPEN)result=tree_begin(c,name,total,offset,n,op==PNNS_TREE_REOPEN);
 else if(op==PNNS_TREE_ADOPT&&!n&&!offset&&!total)result=tree_adopt(c,r->data);
 else if(op==PNNS_TREE_MKDIR&&!n&&!offset&&!total)result=tree_mkdir(c,name);
 else if(op==PNNS_TREE_PUBLISH&&!n&&!offset&&!total)result=tree_publish(c);
 else if(op==PNNS_TREE_CANCEL&&!n&&!offset&&!total)result=tree_cancel(c);
 else if(op==PNNS_BEGIN&&!n&&!offset)result=begin(c,name,total);
 else if(op==PNNS_REOPEN&&!n&&!offset)result=reopen(c,name,total);
 else if(op==PNNS_WRITE)result=write_chunk(c,offset,r->data,n);
 else if(op==PNNS_VERIFY&&!n&&!offset&&!total)result=verify_chunk(c);
 else if(op==PNNS_PUBLISH&&!n&&!offset&&!total)result=publish(c);
 else if(op==PNNS_CANCEL&&!n&&!offset&&!total){
  if(c->fd>=0){if(close_once(c))result=fail(c,PNNEST_IO);else{c->state=PNNS_RETAINED;result=PNNEST_CANCELLED;}}
  else{c->state=PNNS_RETAINED;result=PNNEST_CANCELLED;}
  if(result==PNNEST_CANCELLED){int r=transaction(c,PNNJ_CANCEL,0,0,0,0,0);if(r&&r!=PNNEST_PENDING_DURABILITY)result=r;c->durable=c->recovery=0;}
 }else if(op==PNNS_STATUS&&!n&&!offset&&!total)result=c->state==PNNS_COMPLETE&&!c->durable?PNNEST_PENDING_DURABILITY:PNNEST_OK;
 if(c->tree_active&&result!=PNNEST_OK&&result!=PNNEST_PENDING_DURABILITY)c->tree_failed=1;
 c->busy=0;r->status=result;r->state=c->state;r->completed=c->written;r->verified=c->verified;r->native_status=c->native_status;
 r->source_delete_allowed=c->state==PNNS_COMPLETE&&c->durable;
 return result;
}
#if !defined(PN_STOCK31_SIGNATURE) || PN_STOCK31_SIGNATURE == 0x102dc6b0u
static int native_capacity(const char*root,uint32_t bytes,uint32_t files,uint32_t dirs){
 /* This service owns the separately initialized REL_mount(0,0) namespace.
  * Its exact original ABI is pinned by the resident build, independently of
  * the stock UI's NU drive aliases or a caller's working directory. */
 return pnnest_capacity_check((pnnest_capacity_api*)0x10395410u,0,root,
     pnnest_stock31_bound_volume_bytes(),bytes,files,dirs);
}
#endif
const struct pnns_api *pnns_cm31_api(void){
#if defined(PN_STOCK31_SIGNATURE) && PN_STOCK31_SIGNATURE != 0x102dc6b0u
 return 0;
#else
#if defined(PN_RESIDENT_NEST) && defined(PNR_PHYSICAL31)
 extern int pnnest_stock31_transaction(uint32_t,const char *,uint32_t,uint32_t,uint32_t,const uint8_t *);
#endif
 static const struct pnns_api api={
  (int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u,
  (int32_t(*)(int32_t,void*,uint32_t))0x1039577cu,
  (int32_t(*)(int32_t,const void*,uint32_t))0x10395998u,
  (int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u,
  (int32_t(*)(int32_t))0x10396060u,(int32_t(*)(int32_t))0x10396164u,
  (int32_t(*)(const char*,const char*))0x103963dcu,
  (int32_t(*)(const char*))0x10396518u,(int32_t(*)(void*,const char*))0x10396a1cu,
  (int32_t(*)(void*))0x10396e34u,
  (int32_t(*)(uint8_t*,const char*))0x10396fa8u,native_capacity,
#if defined(PN_RESIDENT_NEST) && defined(PNR_PHYSICAL31)
  0,(int32_t(*)(const char*))0x10396968u,pnnest_stock31_transaction
#else
  0,0,0
#endif
 };return &api;
#endif
}

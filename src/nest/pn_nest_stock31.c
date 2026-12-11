/* SPDX-License-Identifier: MIT */
#include "pn_nest_stock31.h"
#include "pn_nest_capacity.h"
static void copy(void *d,const void *s,uint32_t n){uint8_t *x=d;const uint8_t *y=s;while(n--)*x++=*y++;}
static int equal(const void *a,const void *b,uint32_t n){const uint8_t*x=a,*y=b;uint32_t d=0;while(n--)d|=*x++^*y++;return !d;}
static uint32_t length(const char*s){if(s)for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}
static int leaf(const char*s){uint32_t n=length(s);if(!n||n>128||!pnnest_path_valid(s)||s[n-1]=='.'||s[n-1]==' ')return 0;for(uint32_t i=0;i<n;i++)if(s[i]=='/'||s[i]=='\\')return 0;return 1;}
static int root_ok(const char*s){uint32_t n=length(s),start=3;if(n<5||n>116||s[0]!='A'||s[1]!=':'||s[2]!='\\'||s[n-1]!='\\')return 0;for(uint32_t i=3;i<n;i++){unsigned char c=s[i];if(c=='\\'){if(i==start||s[i-1]=='.'||s[i-1]==' ')return 0;if((i-start==1&&s[start]=='.')||(i-start==2&&s[start]=='.'&&s[start+1]=='.'))return 0;start=i+1;}else if(c<33||c>126||c=='/'||c==':'||c=='*'||c=='?'||c=='"'||c=='<'||c=='>'||c=='|')return 0;}return 1;}
static int held(struct pnns_context*c){return c&&c->api&&c->epoch&&c->lease&&!c->lease(c->owner,c->epoch);}
static int native_ok(struct pnns_context*c,int32_t v){c->native_status=v;return held(c);}
static void hex8(char*p,uint32_t v){static const char h[]="0123456789abcdef";for(unsigned i=0;i<8;i++)p[i]=h[(v>>(28-4*i))&15];}
static int file_active(const struct pnns_context*c){return c->fd>=0||c->state==PNNS_WRITING||c->state==PNNS_VERIFYING||c->state==PNNS_SEALED||c->state==PNNS_PUBLISHED_VERIFY;}
int pnns_blocks_storage(const struct pnns_context*c){return c&&c->api&&(file_active(c)||c->tree_active||c->cursor_live);}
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
static int tree_begin(struct pnns_context*c,const char*name,uint32_t entries,uint32_t bytes,uint32_t files){
 if(pnns_blocks_storage(c))return PNNEST_BUSY;
 if(!c->api->mkdir||!leaf(name)||entries>127||files>entries||bytes>PNNEST_MAX_FILE_BYTES||(!files&&bytes))return PNNEST_INVALID;
 int r=relative_target(c->tree_target,c->root,name);if(r)return r;
 r=target_absent(c,c->tree_target);if(r)return r;
 r=capacity(c,bytes,files,entries+1-files);if(r)return r;
 r=temporary_name(c,c->tree_stage,c->root);if(r)return r;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->mkdir(c->tree_stage);
 if(!v)c->tree_active=1;
 if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_EXISTS)return PNNEST_CONFLICT;
 if(v)return fail(c,PNNEST_IO);
 uint32_t n=length(c->tree_stage);c->tree_stage[n]='\\';c->tree_stage[n+1]=0;
 c->tree_expected=entries;c->tree_completed=c->tree_failed=0;c->state=PNNS_IDLE;return PNNEST_OK;
}
static int tree_mkdir(struct pnns_context*c,const char*name){
 if(!c->tree_active||c->tree_failed||file_active(c)||c->tree_completed>=c->tree_expected)return PNNEST_INVALID;
 int r=relative_target(c->target,c->tree_stage,name);if(r)return r;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->mkdir(c->target);if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_EXISTS)return PNNEST_CONFLICT;
 if(v)return fail(c,PNNEST_IO);
 ++c->tree_completed;return PNNEST_OK;
}
static int tree_publish(struct pnns_context*c){
 if(!c->tree_active||c->tree_failed||file_active(c)||c->cursor_live||c->tree_completed!=c->tree_expected)return PNNEST_INVALID;
 if(!held(c))return fail(c,PNNEST_BUSY);
 uint32_t n=length(c->tree_stage);c->tree_stage[n-1]=0;
 int32_t v=c->api->rename(c->tree_stage,c->tree_target);c->tree_stage[n-1]='\\';
 if(!native_ok(c,v))return fail(c,PNNEST_BUSY);
 if(v==PNNS_EXISTS){c->state=PNNS_RETAINED;return PNNEST_CONFLICT;}
 if(v)return fail(c,PNNEST_IO);
 c->tree_active=0;c->state=PNNS_COMPLETE;return PNNEST_PENDING_DURABILITY;
}
static int tree_cancel(struct pnns_context*c){
 if(!c->tree_active||c->cursor_live)return PNNEST_INVALID;
 if(close_once(c))return fail(c,PNNEST_IO);
 c->tree_active=0;c->tree_failed=1;c->state=PNNS_RETAINED;return PNNEST_CANCELLED;
}
int pnns_bind(struct pnns_context*c,const struct pnns_api*a,const char*root,uint32_t epoch,int(*lease)(void*,uint32_t),void*owner){
 if(!c||!a||!a->open||!a->read||!a->write||!a->seek||!a->flush||!a->close||!a->rename||!epoch||!lease||!root_ok(root)||c->api||c->epoch)return PNNEST_INVALID;
 c->api=a;c->lease=lease;c->owner=owner;c->epoch=epoch;c->fd=-1;c->state=PNNS_IDLE;copy(c->root,root,length(root)+1);return PNNEST_OK;
}
static int begin(struct pnns_context*c,const char*name,uint32_t total){
 if(file_active(c)||c->cursor_live)return PNNEST_BUSY;
 if(c->state==PNNS_FAULT)return PNNEST_IO;
 if((c->tree_active?(!pnnest_path_valid(name)||c->tree_failed||c->tree_completed>=c->tree_expected):!leaf(name))||total>PNNEST_MAX_FILE_BYTES||c->serial==UINT32_MAX)return PNNEST_INVALID;
 int path_result=relative_target(c->target,c->tree_active?c->tree_stage:c->root,name);if(path_result)return path_result;
 c->total=c->written=c->verified=0;
 /* Exact REL attributes translates lower errors individually. Find_First
  * and POSIX stat collapse search errors and cannot establish absence.
  * Exclusive create and no-replace rename remain independent checks. */
 int present=target_absent(c,c->target);
 if(present){if(present==PNNEST_CONFLICT)c->state=PNNS_RETAINED;return present;}
 present=capacity(c,total,1,0);if(present)return present;
 char parent[256];uint32_t n=length(c->target);while(n&&c->target[n-1]!='\\')--n;copy(parent,c->target,n);parent[n]=0;
 path_result=temporary_name(c,c->temporary,parent);if(path_result)return path_result;
 if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t fd=c->api->open(0,c->temporary,PNNS_CREATE_EXCLUSIVE,PNNS_NATIVE_MODE);
 if(fd>=0){c->fd=fd;c->close_attempted=0;}
 if(!native_ok(c,fd))return fail(c,PNNEST_BUSY);
 if(fd==PNNS_EXISTS){c->state=PNNS_RETAINED;return PNNEST_CONFLICT;}
 if(fd<0)return fail(c,PNNEST_IO);
 c->total=total;c->written=c->verified=0;Sha256_Init(&c->expected);c->state=PNNS_WRITING;return PNNEST_OK;
}
static int write_chunk(struct pnns_context*c,uint32_t offset,const void*data,uint32_t n){
 if(c->state!=PNNS_WRITING||c->fd<0||offset!=c->written||!n||n>1024||n>c->total-c->written)return PNNEST_INVALID;
 copy(c->bounce,data,n);if(!held(c))return fail(c,PNNEST_BUSY);
 int32_t v=c->api->write(c->fd,c->bounce,n);if(!native_ok(c,v)||v!=(int32_t)n)return fail(c,PNNEST_IO);
 Sha256_Update(&c->expected,c->bounce,n);c->written+=n;return PNNEST_OK;
}
static int verify_chunk(struct pnns_context*c){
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
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(close_once(c))return fail(c,PNNEST_IO);
 if(c->state==PNNS_PUBLISHED_VERIFY){c->state=PNNS_COMPLETE;if(c->tree_active)++c->tree_completed;return PNNEST_PENDING_DURABILITY;}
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
 v=c->api->open(0,c->target,0,PNNS_NATIVE_MODE);if(v>=0){c->fd=v;c->close_attempted=0;}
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
 else if(op==PNNS_CAPACITY&&!pnns_blocks_storage(c))result=capacity(c,n,offset,total);
 else if(op==PNNS_TREE_BEGIN)result=tree_begin(c,name,total,offset,n);
 else if(op==PNNS_TREE_MKDIR&&!n&&!offset&&!total)result=tree_mkdir(c,name);
 else if(op==PNNS_TREE_PUBLISH&&!n&&!offset&&!total)result=tree_publish(c);
 else if(op==PNNS_TREE_CANCEL&&!n&&!offset&&!total)result=tree_cancel(c);
 else if(op==PNNS_BEGIN&&!n&&!offset)result=begin(c,name,total);
 else if(op==PNNS_WRITE)result=write_chunk(c,offset,r->data,n);
 else if(op==PNNS_VERIFY&&!n&&!offset&&!total)result=verify_chunk(c);
 else if(op==PNNS_PUBLISH&&!n&&!offset&&!total)result=publish(c);
 else if(op==PNNS_CANCEL&&!n&&!offset&&!total){
  if(c->fd>=0){if(close_once(c))result=fail(c,PNNEST_IO);else{c->state=PNNS_RETAINED;result=PNNEST_CANCELLED;}}
  else{c->state=PNNS_RETAINED;result=PNNEST_CANCELLED;}
 }else if(op==PNNS_STATUS&&!n&&!offset&&!total)result=c->state==PNNS_COMPLETE?PNNEST_PENDING_DURABILITY:PNNEST_OK;
 if(c->tree_active&&result!=PNNEST_OK&&result!=PNNEST_PENDING_DURABILITY)c->tree_failed=1;
 c->busy=0;r->status=result;r->state=c->state;r->completed=c->written;r->verified=c->verified;r->native_status=c->native_status;return result;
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
 static const struct pnns_api api={
  (int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u,
  (int32_t(*)(int32_t,void*,uint32_t))0x1039577cu,
  (int32_t(*)(int32_t,const void*,uint32_t))0x10395998u,
  (int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u,
  (int32_t(*)(int32_t))0x10396060u,(int32_t(*)(int32_t))0x10396164u,
  (int32_t(*)(const char*,const char*))0x103963dcu,
  (int32_t(*)(const char*))0x10396518u,(int32_t(*)(void*,const char*))0x10396a1cu,
  (int32_t(*)(void*))0x10396e34u,
  (int32_t(*)(uint8_t*,const char*))0x10396fa8u,native_capacity};return &api;
#endif
}

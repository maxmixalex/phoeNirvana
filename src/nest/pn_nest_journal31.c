/* SPDX-License-Identifier: MIT */
#include "pn_nest_journal31.h"
#include "vendor/7zip/Sha256.h"
#define MAGIC 0x314a4e50u
#define AUTH_MAGIC 0x31414e50u
static void zero(void *v,uint32_t n){uint8_t*p=v;while(n--)*p++=0;}
static void copy(void*v,const void*w,uint32_t n){uint8_t*p=v;const uint8_t*q=w;while(n--)*p++=*q++;}
static int equal(const void*v,const void*w,uint32_t n){const uint8_t*p=v,*q=w;while(n--)if(*p++!=*q++)return 0;return 1;}
static int nonzero(const void*v,uint32_t n){const uint8_t*p=v;while(n--)if(*p++)return 1;return 0;}
static uint32_t length(const char*s){if(s)for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static void put(uint8_t*p,uint32_t v){for(uint32_t i=0;i<4;i++)p[i]=(uint8_t)(v>>(8*i));}
static uint32_t get(const uint8_t*p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int held(struct pnnj31*c){return c&&c->api&&!c->faulted&&c->epoch&&c->lease&&!c->lease(c->owner,c->epoch);}
static int fail(struct pnnj31*c,int rc){c->faulted=1;return rc;}
static void digest(const void*p,uint32_t n,uint8_t d[32]){CSha256 s;Sha256_Init(&s);Sha256_Update(&s,p,n);Sha256_Final(&s,d);}
static int slot(struct pnnj31*c,uint32_t index){uint32_t n=length(c->base);if(index>=20||n>249)return PNNEST_INVALID;copy(c->path,c->base,n);c->path[n++]=(char)(index<4?'0'+index:'a'+index-4);copy(c->path+n,".jrn",5);return 0;}
static int close_fd(struct pnnj31*c,int32_t*fd){if(*fd<0)return 0;if(!held(c))return fail(c,PNNEST_BUSY);int32_t v=c->api->close(*fd);if(v||!held(c))return fail(c,PNNEST_IO);*fd=-1;++c->closed;return 0;}
static int load_path(struct pnnj31*c){
 if(!held(c))return fail(c,PNNEST_BUSY);
 uint8_t attr=0;int32_t v=c->api->attributes(&attr,c->path);
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(v==PNNS_ABSENT)return PNNEST_ABSENT;
 if(v)return fail(c,PNNEST_IO);
 if(attr&30u)return PNNEST_CONFLICT;
 c->reader=c->api->open(0,c->path,0,PNNS_NATIVE_MODE);
 if(c->reader>=0)++c->opened;
 if(!held(c)||c->reader<0)return fail(c,PNNEST_IO);
 v=c->api->read(c->reader,c->readback,sizeof(c->readback));
 if(!held(c)||v!=sizeof(c->readback))return fail(c,PNNEST_CORRUPT);
 uint8_t extra;v=c->api->read(c->reader,&extra,1);
 if(!held(c)||v)return fail(c,PNNEST_CORRUPT);
 return close_fd(c,&c->reader);
}
static int load(struct pnnj31*c,uint32_t index){int rc=slot(c,index);return rc?rc:load_path(c);}
static void encode(struct pnnj31*c,uint32_t phase,const uint8_t*d){
 uint8_t*p=c->record;zero(p,PNNEST_RECORD_BYTES);
 put(p,MAGIC);put(p+4,phase==4?2:1);put(p+8,phase);put(p+12,c->direction);
 put(p+16,c->kind);put(p+20,c->bytes);put(p+24,c->entries);put(p+28,c->direction==2?c->route:0);
 copy(p+32,c->uuid,16);copy(p+48,c->stamp,16);copy(p+64,c->roots,32);
 if(d)copy(p+128,d,32);
 copy(p+160,c->name,length(c->name)+1);
 copy(p+416,c->previous,32);
 /* The completed record survives cleanup of the earlier slots. Its own
  * checksum binds their exact immutable heads, never a source identity. */
 if(phase==4){copy(p+96,c->heads[0],32);copy(p+448,c->heads[1],32);copy(p+480,c->heads[2],32);}
 digest(p,512,p+512);
}
static int decode(struct pnnj31*c,uint32_t phase,const uint8_t*previous,int inspect){
 const uint8_t*p=c->readback;uint8_t h[32];digest(p,512,h);
 int completed=phase==4&&get(p+4)==2;
 if(get(p)!=MAGIC||(!completed&&get(p+4)!=1)||get(p+8)!=phase||get(p+12)!=c->direction||
    get(p+28)!=(c->direction==2?c->route:0)||!equal(p+32,c->uuid,16)||!nonzero(p+48,16)||
    !equal(p+64,c->roots,32)||(!completed&&nonzero(p+96,32))||
    !equal(p+160,c->name,256)||!equal(p+416,previous,32)||(!completed&&nonzero(p+448,64))||
    !equal(p+512,h,32)||(phase==1&&nonzero(p+128,32))||
    (phase>2&&!equal(p+128,c->digest,32))||
    (completed&&(!equal(p+96,c->heads[0],32)||!equal(p+448,c->heads[1],32)||!equal(p+480,c->heads[2],32))))return PNNEST_CORRUPT;
 if(get(p+16)!=c->kind)return PNNEST_CONFLICT;
 if(inspect&&phase==1){
  uint32_t bytes=get(p+20),entries=get(p+24);
  if(bytes>PNNEST_MAX_FILE_BYTES||!entries||entries>128||(c->kind==1&&entries!=1))return PNNEST_CORRUPT;
  c->bytes=bytes;c->entries=entries;
 }else if(get(p+20)!=c->bytes||get(p+24)!=c->entries)return PNNEST_CONFLICT;
 if(phase>1&&!equal(p+48,c->stamp,16))return PNNEST_CORRUPT;
 copy(c->stamp,p+48,16);copy(c->digest,p+128,32);copy(c->previous,p+512,32);return 0;
}
static int completed_chain(struct pnnj31*c){
 int rc=load(c,3);if(rc)return rc;
 const uint8_t*p=c->readback;
 if(get(p+4)!=2||get(p+8)!=4)return PNNEST_CONFLICT;
 uint32_t bytes=get(p+20),entries=get(p+24);
 if(bytes>PNNEST_MAX_FILE_BYTES||!entries||entries>128||(c->kind==1&&entries!=1))return PNNEST_CORRUPT;
 c->bytes=bytes;c->entries=entries;
 copy(c->heads[0],p+96,32);copy(c->heads[1],p+448,32);copy(c->heads[2],p+480,32);
 for(uint32_t i=0;i<3;i++)if(!nonzero(c->heads[i],32))return PNNEST_CORRUPT;
 copy(c->stamp,p+48,16);copy(c->digest,p+128,32);
 rc=decode(c,4,c->heads[2],0);if(rc)return rc;
 copy(c->heads[3],c->previous,32);uint8_t content[32];copy(content,c->digest,32);
 for(uint32_t i=0;i<3;i++){
  rc=load(c,i);if(rc==PNNEST_ABSENT)continue;if(rc)return rc;
  uint8_t first[32]={0};
  rc=decode(c,i+1,i?c->heads[i-1]:first,0);if(rc)return rc;
  if(!equal(c->previous,c->heads[i],32))return PNNEST_CORRUPT;
  copy(c->digest,content,32);
 }
 copy(c->previous,c->heads[3],32);copy(c->digest,content,32);c->phase=4;c->cleanup_only=1;
 return PNNEST_PENDING_DURABILITY;
}
int pnnj31_bind(struct pnnj31*c,const struct pnns_api*a,const char*root,const uint8_t uuid[16],
 uint32_t epoch,int(*lease)(void*,uint32_t),int(*commit)(void*,int32_t),int(*finish_barrier)(void*),void*o){
 uint32_t n=length(root);
 if(!c||c->api||!a||!a->open||!a->read||!a->write||!a->close||!a->attributes||!a->unlink||
    !root||n<8||n>116||root[n-1]!='\\'||!uuid||!nonzero(uuid,16)||!epoch||!lease||!commit||!finish_barrier)return PNNEST_INVALID;
 c->api=a;c->epoch=epoch;c->lease=lease;c->commit=commit;c->finish_barrier=finish_barrier;c->owner=o;
 copy(c->root,root,n+1);copy(c->uuid,uuid,16);c->writer=c->reader=-1;
 CSha256 hash;Sha256_Init(&hash);Sha256_Update(&hash,uuid,16);Sha256_Update(&hash,(const uint8_t*)root,n+1);Sha256_Final(&hash,c->roots);return 0;
}
int pnnj31_select_route(struct pnnj31*c,uint32_t route,const char*target){
 if(!held(c)||c->active||c->writer>=0||c->reader>=0)return PNNEST_BUSY;
 uint32_t n=length(target);if(route>PNNS_ROUTE_LEGACY_SOURCE||n<5||n>116||target[n-1]!='\\')return PNNEST_INVALID;
 c->route=route;
 CSha256 hash;Sha256_Init(&hash);Sha256_Update(&hash,c->uuid,16);
 Sha256_Update(&hash,(const uint8_t*)c->root,length(c->root)+1);
 if(route){
  static const uint8_t domain[]="phoeNirvana Nest route 1";uint8_t encoded[4];put(encoded,route);
  Sha256_Update(&hash,domain,sizeof domain);Sha256_Update(&hash,encoded,sizeof encoded);
  Sha256_Update(&hash,(const uint8_t*)target,n+1);
 }
 Sha256_Final(&hash,c->route_roots);
 /* A route change discards only the readonly in-memory inspection. It must
  * not carry an old target proof or recovery authority into another root. */
 c->phase=c->direction=c->authorization_mask=c->cleanup_only=0;return 0;
}
static int begin(struct pnnj31*c,const char*name,uint32_t direction,uint32_t kind,uint32_t bytes,
 uint32_t entries,uint32_t sequence,const uint8_t stamp[16],int inspect){
 if(!held(c)||c->active||c->writer>=0||c->reader>=0)return PNNEST_BUSY;
 if(!pnnest_path_valid(name)||(direction!=1&&direction!=2)||(kind!=1&&kind!=2)||
    bytes>PNNEST_MAX_FILE_BYTES||!entries||entries>128||!stamp||!nonzero(stamp,16))return PNNEST_INVALID;
 for(uint32_t i=0;name[i];i++)if(name[i]=='/')return PNNEST_INVALID;
 if(direction==2&&c->route)copy(c->roots,c->route_roots,32);
 else {CSha256 hash;Sha256_Init(&hash);Sha256_Update(&hash,c->uuid,16);
  Sha256_Update(&hash,(const uint8_t*)c->root,length(c->root)+1);Sha256_Final(&hash,c->roots);}
 c->direction=direction;c->kind=kind;c->bytes=bytes;c->entries=entries;c->sequence=sequence;c->phase=0;c->authorization_mask=0;c->cleanup_only=0;
 zero(c->name,256);copy(c->name,name,length(name));zero(c->digest,32);zero(c->previous,32);
 /* Keep the private records in the captured launcher parent, outside either
  * queue. The stable lookup key identifies an intent, never a source object. */
 uint32_t n=length(c->root)-5;copy(c->base,c->root,n);copy(c->base+n,".pnnest-",8);n+=8;
 c->base[n++]=(char)('0'+direction);c->base[n++]='-';
 CSha256 hash;uint8_t h[32];Sha256_Init(&hash);Sha256_Update(&hash,c->roots,32);Sha256_Update(&hash,(const uint8_t*)name,length(name)+1);Sha256_Final(&hash,h);
 static const char hex[]="0123456789abcdef";
 for(uint32_t i=0;i<32;i++){c->base[n++]=hex[h[i]>>4];c->base[n++]=hex[h[i]&15];}c->base[n++]='-';c->base[n]=0;
 if(inspect==2)return completed_chain(c);
 int gap=0;
 for(uint32_t i=0;i<4;i++){
  int rc=load(c,i);if(rc==PNNEST_ABSENT){gap=1;continue;}if(rc)return rc;
  if(gap)return fail(c,PNNEST_CORRUPT);
  rc=decode(c,i+1,c->previous,inspect);if(rc)return rc==PNNEST_CONFLICT?rc:fail(c,rc);c->phase=i+1;copy(c->heads[i],c->previous,32);
 }
 if(c->phase)return PNNEST_PENDING_DURABILITY;
 if(!sequence)return 0;
 copy(c->stamp,stamp,16);c->active=1;
 int rc=pnnj31_phase(c,1,0);
 if((rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY)&&!c->faulted&&!c->phase&&c->writer<0&&c->reader<0)c->active=0;
 return rc;
}
int pnnj31_begin(struct pnnj31*c,const char*name,uint32_t direction,uint32_t kind,uint32_t bytes,
 uint32_t entries,uint32_t sequence,const uint8_t stamp[16]){
 return begin(c,name,direction,kind,bytes,entries,sequence,stamp,0);
}
int pnnj31_inspect(struct pnnj31*c,const char*name,uint32_t direction,uint32_t kind){
 /* Complete readonly chain inspection. Old counts describe the destination,
  * never the current source and never a grant to remove it after a reset. */
 static const uint8_t unused[16]={1};return begin(c,name,direction,kind,0,1,0,unused,1);
}
int pnnj31_inspect_completed(struct pnnj31*c,const char*name,uint32_t direction,uint32_t kind){
 static const uint8_t unused[16]={1};return begin(c,name,direction,kind,0,1,0,unused,2);
}
int pnnj31_discover(struct pnnj31*c,const char*file,uint32_t direction){
 if(!held(c)||c->active||c->writer>=0||c->reader>=0)return PNNEST_BUSY;
 if(length(file)!=80||!equal(file,".pnnest-",8)||(direction!=1&&direction!=2)||
    file[8]!=(char)('0'+direction)||file[9]!='-'||file[74]!='-'||
    (file[75]!='0'&&file[75]!='3')||!equal(file+76,".jrn",5))return PNNEST_INVALID;
 for(uint32_t i=10;i<74;i++)if(!((file[i]>='0'&&file[i]<='9')||(file[i]>='a'&&file[i]<='f')))return PNNEST_INVALID;
 uint32_t parent=length(c->root)-5;copy(c->path,c->root,parent);copy(c->path+parent,file,81);
 int rc=load_path(c);if(rc)return rc;
 /* Other fixed routes have distinct lookup keys. Validate the record before
  * skipping it, without interpreting it under this route or granting rights. */
 uint8_t checksum[32];digest(c->readback,512,checksum);
 if(!equal(checksum,c->readback+512,32)||get(c->readback)!=MAGIC||get(c->readback+12)!=direction)return PNNEST_CORRUPT;
 uint32_t route=get(c->readback+28);
 if(route>PNNS_ROUTE_LEGACY_SOURCE||(direction==1&&route))return PNNEST_CONFLICT;
 if(direction==2&&route!=c->route)return 0;
 char name[256];copy(name,c->readback+160,256);uint32_t kind=get(c->readback+16);
 if(length(name)==256||!pnnest_path_valid(name)||(kind!=1&&kind!=2))return PNNEST_CORRUPT;
 rc=pnnj31_inspect_completed(c,name,direction,kind);
 if(rc==PNNEST_ABSENT||rc==PNNEST_CONFLICT){
  rc=pnnj31_inspect(c,name,direction,kind);
  if(rc==PNNEST_PENDING_DURABILITY&&c->phase==4)return PNNEST_CONFLICT;
 }
 if(rc!=PNNEST_PENDING_DURABILITY)return rc?rc:PNNEST_CORRUPT;
 if(!equal(c->base+parent,file,75))return PNNEST_CORRUPT;
 /* phase4 owns discovery of a completed chain; otherwise its first slot
  * owns discovery. This avoids duplicate notices without a permanent list. */
 return (c->phase==4)!=(file[75]=='3')?0:PNNEST_PENDING_DURABILITY;
}
static int write_record(struct pnnj31*c,uint32_t index){
 int rc=slot(c,index);if(rc)return rc;
 if(c->api->capacity){rc=c->api->capacity(c->root,PNNEST_RECORD_BYTES,1,0);if(rc)return rc;}
 if(!held(c))return fail(c,PNNEST_BUSY);
 c->writer=c->api->open(0,c->path,PNNS_CREATE_EXCLUSIVE,PNNS_NATIVE_MODE);
 if(c->writer>=0)++c->opened;
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(c->writer==PNNS_EXISTS){c->writer=-1;return PNNEST_CONFLICT;}if(c->writer<0)return fail(c,PNNEST_IO);
 int32_t v=c->api->write(c->writer,c->record,sizeof(c->record));
 if(!held(c)||v!=sizeof(c->record))return fail(c,PNNEST_IO);
 rc=load(c,index);if(rc)return fail(c,rc);
 if(!equal(c->record,c->readback,sizeof(c->record)))return fail(c,PNNEST_CORRUPT);
 if(!held(c))return fail(c,PNNEST_BUSY);
 /* The ACTUAL writer still has the original write state. A freshly opened
  * reader is never silently promoted into a working volume-commit handle. */
 rc=c->commit(c->owner,c->writer);if(rc||!held(c))return fail(c,rc?rc:PNNEST_BUSY);
 rc=close_fd(c,&c->writer);if(rc)return rc;
 return 0;
}
int pnnj31_phase(struct pnnj31*c,uint32_t phase,const uint8_t d[32]){
 if(!held(c)||!c->active||c->cleanup_only||c->writer>=0||c->reader>=0||phase!=c->phase+1||phase>4||
    (phase!=1&&!d)||(phase>2&&!equal(d,c->digest,32)))return PNNEST_INVALID;
 encode(c,phase,d);int rc=write_record(c,phase-1);if(rc)return rc;
 c->phase=phase;if(d)copy(c->digest,d,32);copy(c->previous,c->record+512,32);copy(c->heads[phase-1],c->previous,32);return 0;
}
static int auth_owned(struct pnnj31*c){
 const uint8_t*p=c->readback;uint8_t h[32];digest(p,512,h);int parent=0;
 for(uint32_t i=0;i<c->phase;i++)if(equal(p+416,c->heads[i],32))parent=1;
 return get(p)==AUTH_MAGIC&&get(p+4)==1&&get(p+8)==5&&get(p+12)==c->direction&&
   get(p+16)==c->kind&&get(p+20)==c->bytes&&get(p+24)==c->entries&&get(p+28)==(c->direction==2?c->route:0)&&
   equal(p+32,c->uuid,16)&&nonzero(p+48,16)&&equal(p+64,c->roots,32)&&!nonzero(p+96,32)&&
   equal(p+128,c->digest,32)&&equal(p+160,c->name,256)&&parent&&!nonzero(p+448,64)&&equal(p+512,h,32);
}
static int inspect_auth(struct pnnj31*c,uint32_t index){
 int rc=slot(c,index);if(rc)return rc;if(!held(c))return fail(c,PNNEST_BUSY);
 uint8_t attr;int32_t v=c->api->attributes(&attr,c->path);
 if(!held(c))return fail(c,PNNEST_BUSY);
 if(v==PNNS_ABSENT)return PNNEST_ABSENT;
 if(v)return fail(c,PNNEST_IO);
 if(attr&30u)return PNNEST_CONFLICT;
 c->reader=c->api->open(0,c->path,0,PNNS_NATIVE_MODE);if(c->reader>=0)++c->opened;
 if(!held(c)||c->reader<0)return fail(c,PNNEST_IO);
 v=c->api->read(c->reader,c->readback,sizeof(c->readback));
 if(!held(c)||v<0)return fail(c,PNNEST_IO);
 int complete=v==sizeof(c->readback);uint8_t extra;
 if(complete){v=c->api->read(c->reader,&extra,1);if(v<0||!held(c))return fail(c,PNNEST_IO);complete=!v;}
 rc=close_fd(c,&c->reader);if(rc)return rc;
 /* A torn old authorization never grants rights and is never overwritten.
  * Fresh consent and comparison may use another absent slot; it does not
  * fall back to any older base journal phase. Keep the uncertain file. */
 return complete&&auth_owned(c)?0:PNNEST_CONFLICT;
}
int pnnj31_adopt(struct pnnj31*c,const uint8_t d[32],const uint8_t stamp[16]){
 if(!held(c)||c->active||!c->phase||c->phase>4||c->writer>=0||c->reader>=0||!d||!stamp||!nonzero(stamp,16))return PNNEST_INVALID;
 if(c->phase>1&&!equal(d,c->digest,32))return PNNEST_CONFLICT;
 uint8_t old_digest[32];copy(old_digest,c->digest,32);copy(c->digest,d,32);
 uint32_t available=20;c->authorization_mask=0;
 for(uint32_t i=4;i<20;i++){
  int rc=inspect_auth(c,i);
  if(rc==PNNEST_ABSENT){if(available==20)available=i;}
  else if(!rc)c->authorization_mask|=1u<<(i-4);
  else if(rc!=PNNEST_CONFLICT)return rc;
 }
 if(available==20){copy(c->digest,old_digest,32);return PNNEST_LIMIT;}
 uint8_t old_stamp[16];copy(old_stamp,c->stamp,16);copy(c->stamp,stamp,16);
 encode(c,5,d);copy(c->stamp,old_stamp,16);put(c->record,AUTH_MAGIC);digest(c->record,512,c->record+512);
 int rc=write_record(c,available);if(rc)return rc;
 c->authorization_mask|=1u<<(available-4);c->active=1;return 0;
}
int pnnj31_finish(struct pnnj31*c){
 if(!held(c)||!c->active||c->phase!=4||c->writer>=0||c->reader>=0)return PNNEST_INVALID;
 /* Conditional cleanup applies only to this instance's exact completed
  * chain while its namespace lease is still held. Reset never reaches here. */
 uint8_t last[32];copy(last,c->previous,32);
 if(c->cleanup_only){int rc=completed_chain(c);if(rc!=PNNEST_PENDING_DURABILITY)return fail(c,rc?rc:PNNEST_CORRUPT);}
 else{
  zero(c->previous,32);
  for(uint32_t i=0;i<4;i++){
   int rc=load(c,i);if(rc)return fail(c,rc);
   rc=decode(c,i+1,c->previous,0);if(rc)return fail(c,rc);
  }
 }
 if(!equal(last,c->previous,32))return fail(c,PNNEST_CONFLICT);
 for(uint32_t i=4;i<20;i++)if(c->authorization_mask&(1u<<(i-4))){
  int rc=inspect_auth(c,i);if(rc)return fail(c,rc);
  int32_t v=c->api->unlink(c->path);if(v||!held(c))return fail(c,PNNEST_IO);++c->removed;
 }
 /* Keep the completed record until cleanup of every earlier owned record
  * has crossed a real volume barrier. A reset may resume only the separate
  * completed-cleanup path, after current source absence and full target
  * comparison; this gap is never accepted by ordinary begin. */
 for(uint32_t i=0;i<3;i++){
  int rc=load(c,i);if(rc==PNNEST_ABSENT&&c->cleanup_only)continue;if(rc)return fail(c,rc);
  if(!equal(c->readback+512,c->heads[i],32))return fail(c,PNNEST_CONFLICT);
  if(!held(c))return fail(c,PNNEST_BUSY);
  int32_t v=c->api->unlink(c->path);if(v||!held(c))return fail(c,PNNEST_IO);++c->removed;
 }
 int rc=c->finish_barrier(c->owner);if(rc||!held(c))return fail(c,rc?rc:PNNEST_BUSY);
 rc=slot(c,3);if(rc)return fail(c,rc);
 if(c->api->unlink(c->path)||!held(c))return fail(c,PNNEST_IO);
 ++c->removed;
 rc=c->finish_barrier(c->owner);if(rc||!held(c))return fail(c,rc?rc:PNNEST_BUSY);
 c->active=0;c->phase=0;c->cleanup_only=0;return 0;
}
int pnnj31_cancel(struct pnnj31*c){if(!held(c)||c->writer>=0||c->reader>=0)return PNNEST_BUSY;c->active=0;return PNNEST_PENDING_DURABILITY;}

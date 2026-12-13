/* SPDX-License-Identifier: MIT
 * Synthetic mounted-filesystem fixture. Runs the actual resident transaction
 * policy, journal and destination stream, without native OS/media claims. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pn_nest_journal31.h"

static struct pnnj31 pnr_nest_journal;
static struct pnns_context pnr_nest_destination;
static struct { uint32_t epoch; } pnr_configuration={17};
static struct { struct { uint64_t last_txid; } transaction; } pnr_format3={{9}};
static struct { uint32_t fault; } pnr_stats;
static uint32_t nest_authorization_commit;
#define PNR_LOWER_FAULT 1u
static int lost;
static void copy(void *a,const void *b,uint32_t n){memcpy(a,b,n);}
static int nest_lease(void *o,uint32_t e){(void)o;return lost||e!=pnr_configuration.epoch;}
static const char root[]="A:\\documents\\";
static const char queue[]="A:\\documents\\phoeNirvana\\nest\\";
static const char leaf[]="笔记 甲.tns";
static const uint8_t uuid[16]={1,2,3},stamp[16]={17,5,9};
static uint8_t original[2301],hash[32];

struct file {char path[256];uint8_t data[4096];uint32_t bytes,generation;int present,directory;};
static struct file files[40];
struct handle {struct file *file;uint32_t offset;int live,writer;};
static struct handle handles[16];
static unsigned writes,creates,renames,unlinks,commits,barriers;
static uint32_t generation=100;
static int source_present=1,source_deletes;
static uint32_t source_generation=1;
static struct file *find(const char *p){for(unsigned i=0;i<40;i++)if(files[i].present&&!strcmp(p,files[i].path))return files+i;return 0;}
static struct file *create(const char *p,int directory){
 assert(!find(p));for(unsigned i=0;i<40;i++)if(!files[i].present){
  memset(files+i,0,sizeof files[i]);strcpy(files[i].path,p);files[i].present=1;
  files[i].generation=++generation;files[i].directory=directory;++creates;return files+i;
 }assert(0);return 0;
}
static int32_t attributes(uint8_t *a,const char *p){struct file*f=find(p);if(!f)return PNNS_ABSENT;*a=f->directory?16:0;return 0;}
static int32_t open_file(uint32_t unused,const char *p,uint32_t flags,uint32_t mode){
 (void)unused;assert(mode==PNNS_NATIVE_MODE);struct file*f=find(p);
 if(flags==PNNS_CREATE_EXCLUSIVE){if(f)return PNNS_EXISTS;f=create(p,0);}
 else {assert(!flags);if(!f)return PNNS_ABSENT;}
 assert(!f->directory);for(unsigned i=0;i<16;i++)if(!handles[i].live){handles[i]=(struct handle){f,0,1,flags!=0};return (int32_t)i;}
 assert(0);return -1;
}
static struct handle *handle(int32_t fd){assert(fd>=0&&fd<16&&handles[fd].live);return handles+fd;}
static int32_t read_file(int32_t fd,void *p,uint32_t n){struct handle*h=handle(fd);if(n>h->file->bytes-h->offset)n=h->file->bytes-h->offset;memcpy(p,h->file->data+h->offset,n);h->offset+=n;return (int32_t)n;}
static int32_t write_file(int32_t fd,const void *p,uint32_t n){struct handle*h=handle(fd);assert(h->writer&&h->offset+n<=sizeof h->file->data);memcpy(h->file->data+h->offset,p,n);h->offset+=n;h->file->bytes=h->offset;++writes;return (int32_t)n;}
static int32_t seek_file(int32_t fd,int32_t offset,uint32_t mode){struct handle*h=handle(fd);assert(offset==0&&(mode==0||mode==2));h->offset=mode?h->file->bytes:0;return (int32_t)h->offset;}
static int32_t close_file(int32_t fd){handle(fd)->live=0;return 0;}
static int32_t flush_file(int32_t fd){(void)handle(fd);return 0;}
static int32_t rename_file(const char *a,const char *b){struct file*f=find(a);assert(f);if(find(b))return PNNS_EXISTS;strcpy(f->path,b);++renames;return 0;}
static int32_t mkdir_file(const char *p){if(find(p))return PNNS_EXISTS;create(p,1);return 0;}
static int32_t unlink_file(const char *p){struct file*f=find(p);assert(f);f->present=0;++unlinks;return 0;}
static int commit(void *o,int32_t fd){(void)o;assert(handle(fd)->writer);++commits;return 0;}
static int commit_target(int32_t fd){(void)handle(fd);++commits;return 0;}
static int capacity(const char *p,uint32_t bytes,uint32_t count,uint32_t directories){
 (void)p;(void)bytes;(void)count;(void)directories;return 0;
}
static int barrier(void *o){(void)o;assert(!source_present);++barriers;return 0;}
static int nest_journal_start(uint32_t direction,uint32_t phase,const char *name,uint32_t kind,uint32_t bytes,uint32_t entries){
 if(phase==PNNJ_INSPECT)return pnnj31_inspect(&pnr_nest_journal,name,direction,kind);
 return pnnj31_begin(&pnr_nest_journal,name,direction,kind,bytes,entries,
                    phase==PNNJ_BEGIN?pnr_nest_destination.last_sequence:0,stamp);
}
/* Definitions are extracted byte-for-byte from resident31.c by the test. */
#include "nest_recovery_identity_under_test.inc"
static const struct pnns_api api={.open=open_file,.read=read_file,.write=write_file,
 .seek=seek_file,.flush=flush_file,.close=close_file,.rename=rename_file,.mkdir=mkdir_file,
 .attributes=attributes,.capacity=capacity,.commit_published=commit_target,.unlink=unlink_file,
 .transaction=pnnest_stock31_transaction};
static void bind(void){
 memset(&pnr_nest_journal,0,sizeof pnr_nest_journal);
 memset(&pnr_nest_destination,0,sizeof pnr_nest_destination);
 memset(handles,0,sizeof handles);
 assert(!pnnj31_bind(&pnr_nest_journal,&api,queue,uuid,pnr_configuration.epoch,nest_lease,commit,barrier,0));
 assert(!pnnj31_select_route(&pnr_nest_journal,PNNS_ROUTE_CURRENT,root));
 assert(!pnns_bind(&pnr_nest_destination,&api,root,pnr_configuration.epoch,nest_lease,0));
}
static struct pnns_request q;
static int request(uint32_t op){
 q.operation=op;q.sequence=pnr_nest_destination.last_sequence+1;
 int rc=pnns_request(&pnr_nest_destination,&q);assert(q.status==rc);return rc;
}
static void consume_delete_receipt(void){
 if(q.source_delete_allowed){assert(source_present);source_present=0;++source_deletes;}
}
static void write_all(void){
 q.total=0;for(unsigned at=0;at<sizeof original;){
  unsigned n=sizeof original-at;if(n>1024)n=1024;
  q.offset=at;q.bytes=n;memcpy(q.data,original+at,n);assert(!request(PNNS_WRITE));at+=n;
 }q.offset=q.bytes=0;
}
static int verify(void){int rc;do{rc=request(PNNS_VERIFY);}while(!rc&&(q.state==PNNS_VERIFYING||q.state==PNNS_PUBLISHED_VERIFY));return rc;}
static struct file *target(void){char p[256];snprintf(p,sizeof p,"%s%s",root,leaf);return find(p);}
static void ensure_target(void){struct file*f=target();assert(f&&!f->directory&&f->bytes==sizeof original&&!memcmp(f->data,original,sizeof original));}
static void make_old(uint32_t phase,uint32_t kind){
 assert(!pnnj31_begin(&pnr_nest_journal,leaf,PNNEST_OUTBOUND,kind,kind==1?sizeof original:0,1,7,stamp));
 for(uint32_t p=2;p<=phase;p++)assert(!pnnj31_phase(&pnr_nest_journal,p,hash));
 if(phase>=3){char p[256];snprintf(p,sizeof p,"%s%s",root,leaf);struct file*f=create(p,kind==2);
  if(kind==1){memcpy(f->data,original,sizeof original);f->bytes=sizeof original;}}
 bind();strcpy(q.name,leaf);q.total=kind==1?sizeof original:0;
}
static void assert_retained(unsigned old_writes,unsigned old_creates){
 assert(source_present&&!source_deletes&&!q.source_delete_allowed);
 assert(!pnr_nest_journal.active&&writes==old_writes&&creates==old_creates&&!unlinks);
}
int main(int argc,char **argv){
 assert(argc==2);for(unsigned i=0;i<sizeof original;i++)original[i]=(uint8_t)(i*31u+(i>>8));
 CSha256 sha;Sha256_Init(&sha);Sha256_Update(&sha,original,sizeof original);Sha256_Final(&sha,hash);bind();
 if(!strcmp(argv[1],"ordinary-move")){
  strcpy(q.name,leaf);q.total=sizeof original;assert(!request(PNNS_BEGIN));write_all();
  assert(!verify()&&q.state==PNNS_SEALED&&!q.source_delete_allowed);
  assert(!request(PNNS_PUBLISH)&&!verify()&&q.state==PNNS_COMPLETE);ensure_target();
  consume_delete_receipt();assert(!source_present&&source_deletes==1);
  assert(!request(PNNS_FINISH)&&!pnr_nest_journal.active&&barriers==2);ensure_target();
 }else if(!strcmp(argv[1],"same-source-after-restart")||!strcmp(argv[1],"identical-replacement")||!strcmp(argv[1],"repeated-consent")){
  make_old(3,1);unsigned old_writes=writes,old_creates=creates;
  if(strcmp(argv[1],"same-source-after-restart"))++source_generation;
  assert(!request(PNNS_REOPEN));write_all();
  int rc=verify();consume_delete_receipt();
  if(rc!=PNNEST_CONFLICT||!source_present){fprintf(stderr,"recovery granted deletion of generation %u\n",source_generation);return 9;}
  assert_retained(old_writes,old_creates);ensure_target();
  assert(request(PNNS_CANCEL)==PNNEST_CANCELLED);assert_retained(old_writes,old_creates);
  if(!strcmp(argv[1],"repeated-consent")){
   bind();q.offset=q.bytes=0;q.total=sizeof original;
   assert(!request(PNNS_REOPEN));write_all();assert(verify()==PNNEST_CONFLICT);
   consume_delete_receipt();assert_retained(old_writes,old_creates);ensure_target();
  }
 }else if(!strcmp(argv[1],"missing-target-phase1")||!strcmp(argv[1],"missing-target-phase2")){
  make_old(argv[1][strlen(argv[1])-1]=='1'?1:2,1);unsigned old_writes=writes,old_creates=creates;
  assert(request(PNNS_REOPEN)==PNNEST_CONFLICT);assert_retained(old_writes,old_creates);assert(!target());
 }else if(!strcmp(argv[1],"identical-replacement-tree")){
  make_old(3,2);++source_generation;unsigned old_writes=writes,old_creates=creates;
  assert(!request(PNNS_TREE_REOPEN));memcpy(q.data,hash,32);
  assert(request(PNNS_TREE_ADOPT)==PNNEST_CONFLICT);consume_delete_receipt();assert_retained(old_writes,old_creates);
  assert(request(PNNS_TREE_CANCEL)==PNNEST_CANCELLED);assert_retained(old_writes,old_creates);assert(target()->directory);
 }else if(!strcmp(argv[1],"source-absent-cleanup")||!strcmp(argv[1],"source-absent-second-interruption")){
  make_old(3,1);source_present=0;ensure_target();
  assert(pnnj31_inspect(&pnr_nest_journal,leaf,2,1)==PNNEST_PENDING_DURABILITY);
  pnr_nest_destination.last_sequence=11;
  /* This models the existing pending-finish caller's independently checked
   * source absence and complete target; this path never deletes a source. */
  assert(!nest_journal_adopt_to(hash,PNNEST_SOURCE_REMOVED));
  if(!strcmp(argv[1],"source-absent-second-interruption")){
   bind();assert(pnnj31_inspect_completed(&pnr_nest_journal,leaf,2,1)==PNNEST_PENDING_DURABILITY);
   pnr_nest_destination.last_sequence=19;assert(!nest_journal_adopt_to(hash,PNNEST_SOURCE_REMOVED));
  }
  assert(!pnnj31_finish(&pnr_nest_journal)&&barriers==2&&!source_deletes);ensure_target();
 }else if(!strcmp(argv[1],"early-phase-no-cleanup")){
  make_old(2,1);unsigned old_writes=writes,old_creates=creates;source_present=0;
  assert(pnnj31_inspect(&pnr_nest_journal,leaf,2,1)==PNNEST_PENDING_DURABILITY);
  pnr_nest_destination.last_sequence=11;
  assert(nest_journal_adopt_to(hash,PNNEST_SOURCE_REMOVED)==PNNEST_CONFLICT);
  assert(writes==old_writes&&creates==old_creates&&!unlinks&&!pnr_nest_journal.active);
 }else return 2;
 puts("ok");return 0;
}

/* SPDX-License-Identifier: MIT — synthetic callback fault tests. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pn_nest_stock31.h"
static struct pnns_context c;
static struct pnns_request q;
static unsigned char file[4096],published[4096];
static unsigned size,pos,closes,opens,writes,renames,seq,mkdirs,finds,findcloses,attrs;
static int lost,mode,existing,close_bad,short_write,corrupt,capacity_result,tree_published;
static int regular_existing,journal_pending,adopt_result;static unsigned adoptions,journal_phase=3,ready_calls,publication_calls,old_temp_collisions;
static int lease(void*o,uint32_t e){(void)o;return lost||e!=17;}
static int32_t op(uint32_t x,const char*p,uint32_t flags,uint32_t access){
 assert(x==0&&access==0x100&&strstr(p,"A:\\documents\\")==p);opens++;
 if(flags){assert(flags==0x502);if(mode==1||old_temp_collisions){if(old_temp_collisions)--old_temp_collisions;return -3025;}size=0;}else {assert(flags==0);if(mode==2)return -55;if(!existing&&!renames)return -3024;}
 pos=0;return 7;
}
static int32_t rd(int32_t f,void*b,uint32_t n){assert(f==7&&n<=1024);if(n>size-pos)n=size-pos;memcpy(b,file+pos,n);if(corrupt&&n)((unsigned char*)b)[0]^=1;pos+=n;return (int32_t)n;}
static int32_t wr(int32_t f,const void*b,uint32_t n){assert(f==7&&n<=1024);writes++;if(short_write)--n;memcpy(file+pos,b,n);pos+=n;size=pos;return (int32_t)n;}
static int32_t seek(int32_t f,int32_t o,uint32_t w){assert(f==7&&!o&&(w==0||w==2));pos=w==2?size:0;return (int32_t)pos;}
static int32_t flush(int32_t f){assert(f==7);return 0;}
static int32_t close_file(int32_t f){assert(f==7);closes++;return close_bad?-3:0;}
static int32_t rename_file(const char*a,const char*b){assert(strstr(a,".pnnest-")&&strstr(b,"A:\\documents\\")==b);renames++;if(existing)return -3025;if(!strcmp(b,c.tree_target))tree_published=1;memcpy(published,file,size);return 0;}
static int32_t mkdir_file(const char*p){assert(strstr(p,"A:\\documents\\.pnnest-")==p);mkdirs++;return 0;}
static int32_t first(void*p,const char*n){(void)p;assert(strstr(n,"A:\\documents\\")==n);finds++;if(mode==3)lost=1;return existing?0:-3024;}
static int32_t end(void*p){(void)p;findcloses++;return close_bad?-3:0;}
static int32_t attributes(uint8_t*a,const char*p){assert(strstr(p,"A:\\documents\\")==p);attrs++;if(mode==3)lost=1;if(mode==2)return -55;if(tree_published&&!strcmp(p,c.tree_target)){*a=16;return 0;}*a=existing?(regular_existing?0x20:0x30):0;return existing?0:-3024;}
static int capacity_check(const char*p,uint32_t bytes,uint32_t files,uint32_t dirs){assert(!strcmp(p,"A:\\documents\\")&&bytes<=0x7fffffffu&&files+dirs<=128);return capacity_result;}
static const struct pnns_api api={op,rd,wr,seek,flush,close_file,rename_file,mkdir_file,first,end,attributes,capacity_check,0,0,0};
static void reset(void){memset(&c,0,sizeof c);memset(&q,0,sizeof q);memset(file,0,sizeof file);memset(published,0,sizeof published);size=pos=closes=opens=writes=renames=seq=mkdirs=finds=findcloses=attrs=0;lost=mode=existing=close_bad=short_write=corrupt=tree_published=0;assert(!pnns_bind(&c,&api,"A:\\documents\\",17,lease,0));}
static int run(unsigned op){q.operation=op;q.sequence=++seq;int rc=pnns_request(&c,&q);assert(q.status==rc&&q.source_delete_allowed==(c.state==PNNS_COMPLETE&&c.durable));return rc;}
static int journal(unsigned phase,const char*name,unsigned kind,unsigned bytes,unsigned entries,const uint8_t*digest){
 (void)name;(void)kind;(void)bytes;(void)entries;
 if(phase==PNNJ_PROBE||phase==PNNJ_INSPECT)return journal_pending?PNNEST_PENDING_DURABILITY:0;
 if(phase==PNNJ_RESTART_ALLOWED)return journal_phase<=2?0:PNNEST_CONFLICT;
 if(phase==PNNJ_RESTART_READY){assert(digest&&journal_phase<=2&&!c.durable);++ready_calls;if(adopt_result)return adopt_result;journal_phase=2;return 0;}
 if(phase==PNNJ_PUBLISHED){assert(journal_phase==2&&digest&&!c.durable);++publication_calls;journal_phase=3;return 0;}
 if(phase==PNNJ_ADOPT){
  assert(digest&&!writes&&!renames);
  if(kind==2)assert(c.tree_active&&c.recovery==3&&c.tree_completed==c.tree_expected);
  else assert(c.fd==7&&c.state==PNNS_COMPARING&&c.written==c.total);
  ++adoptions;return adopt_result;
 }
 if(phase==PNNJ_CANCEL)return PNNEST_PENDING_DURABILITY;
 assert(phase==PNNJ_REMOVED||phase==PNNJ_FINISH);return 0;
}
static void attach_journal(void){static struct pnns_api native;native=api;native.transaction=journal;c.api=&native;}
static void recovery(unsigned bytes){
 attach_journal();
 existing=regular_existing=journal_pending=1;size=bytes;
 for(unsigned i=0;i<bytes;i++)file[i]=(unsigned char)(i*31);
 strcpy(q.name,"output.txt");q.total=bytes;
 assert(run(PNNS_BEGIN)==PNNEST_PENDING_DURABILITY&&!c.durable&&!opens);
 assert(!run(PNNS_REOPEN)&&c.fd==7&&c.state==PNNS_COMPARING);q.total=0;
}
static void restart(unsigned bytes,unsigned phase){
 attach_journal();journal_pending=1;journal_phase=phase;strcpy(q.name,"output.txt");q.total=bytes;
 assert(run(PNNS_BEGIN)==PNNEST_PENDING_DURABILITY&&!c.durable&&!opens);
 assert(!run(PNNS_REOPEN)&&c.state==PNNS_WRITING&&c.recovery==2&&!c.durable&&!ready_calls);q.total=0;
}
static void begin(unsigned n){strcpy(q.name,"output.txt");q.total=n;assert(!run(PNNS_BEGIN));assert(pnns_blocks_storage(&c));q.total=0;}
static void write_all(unsigned n){for(unsigned i=0;i<n;){q.offset=i;q.bytes=n-i>1024?1024:n-i;for(unsigned j=0;j<q.bytes;j++)q.data[j]=(unsigned char)((i+j)*31);assert(!run(PNNS_WRITE));i+=q.bytes;}q.offset=q.bytes=0;}
static int verify(void){int r;do{r=run(PNNS_VERIFY);}while(!r&&(c.state==PNNS_VERIFYING||c.state==PNNS_PUBLISHED_VERIFY));return r;}
int main(int argc,char**argv){assert(argc==2);reset();
 if(!strcmp(argv[1],"complete")){begin(2301);write_all(2301);assert(!verify()&&c.state==PNNS_SEALED);assert(!run(PNNS_PUBLISH));assert(verify()==PNNEST_PENDING_DURABILITY);assert(!pnns_blocks_storage(&c)&&closes==2&&renames==1&&!memcmp(file,published,size));}
 else if(!strcmp(argv[1],"empty")){begin(0);assert(!verify());assert(!run(PNNS_PUBLISH));assert(verify()==2&&size==0);}
 else if(!strcmp(argv[1],"conflict")){begin(3);write_all(3);assert(!verify());existing=1;assert(run(PNNS_PUBLISH)==PNNEST_CONFLICT&&renames==1&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"preflight")){existing=1;strcpy(q.name,"output.txt");assert(run(PNNS_BEGIN)==PNNEST_CONFLICT&&attrs==1&&opens==0&&closes==0&&writes==0&&renames==0);}
 else if(!strcmp(argv[1],"preflight-error")){mode=2;strcpy(q.name,"output.txt");assert(run(PNNS_BEGIN)==PNNEST_IO&&attrs==1&&opens==0&&closes==0&&writes==0);}
 else if(!strcmp(argv[1],"preflight-lease")){mode=3;strcpy(q.name,"output.txt");assert(run(PNNS_BEGIN)==PNNEST_BUSY&&attrs==1&&!opens&&!closes&&!writes);lost=0;assert(run(PNNS_BEGIN)==PNNEST_IO&&!opens);}
 else if(!strcmp(argv[1],"exclusive")){mode=1;strcpy(q.name,"safe");assert(run(PNNS_BEGIN)==PNNEST_CONFLICT&&writes==0);}
 else if(!strcmp(argv[1],"short")){begin(3);short_write=1;q.bytes=3;assert(run(PNNS_WRITE)==PNNEST_IO&&closes==1);assert(run(PNNS_CANCEL)==PNNEST_IO&&closes==1);}
 else if(!strcmp(argv[1],"corrupt")){begin(3);write_all(3);corrupt=1;assert(verify()==PNNEST_CORRUPT&&renames==0);}
 else if(!strcmp(argv[1],"close")){begin(3);write_all(3);close_bad=1;assert(verify()==PNNEST_IO&&closes==1&&pnns_blocks_storage(&c));assert(run(PNNS_CANCEL)==PNNEST_IO&&closes==1);}
 else if(!strcmp(argv[1],"lease")){begin(3);lost=1;q.bytes=3;assert(run(PNNS_WRITE)==PNNEST_BUSY&&writes==0&&closes==0&&pnns_blocks_storage(&c));lost=0;q.bytes=0;assert(run(PNNS_CANCEL)==PNNEST_IO&&closes==0&&pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"cancel")){begin(3);assert(run(PNNS_CANCEL)==PNNEST_CANCELLED&&closes==1&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"paths")){const char*bad[]={"../x","x/y","x\\y","x.","phoe-os.pnsc",".pnnest-foreign","x ","a:b",""};for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){strcpy(q.name,bad[i]);assert(run(PNNS_BEGIN)==PNNEST_INVALID);}assert(!opens);}
 else if(!strcmp(argv[1],"sequence")){begin(3);q.operation=PNNS_CANCEL;assert(pnns_request(&c,&q)==PNNEST_BUSY&&closes==0);}
 else if(!strcmp(argv[1],"utf8")){const char*names[]={"user notes.tns","中文笔记.tns","中文 Notes 1.tns","école.tns"};for(unsigned i=0;i<sizeof(names)/sizeof(*names);i++){reset();strcpy(q.name,names[i]);assert(!run(PNNS_BEGIN));assert(!verify());assert(!run(PNNS_PUBLISH));assert(verify()==PNNEST_PENDING_DURABILITY);}}
 else if(!strcmp(argv[1],"root-utf8")){
  const char*good[]={"A:\\documents\\phoeNirvana\\nest\\","A:\\documents\\我的工具\\nest\\","A:\\documents\\My Apps\\nest\\","A:\\documents\\école\\nest\\"};
  const char*bad[]={"A:\\documents\\..\\nest\\","A:\\documents\\x \\nest\\","A:\\documents\\x.\\nest\\","A:\\documents\\x/y\\nest\\","A:\\documents\\x:\\nest\\","A:\\documents\\\xff\\nest\\","A:\\documents\\\xc0\xaf\\nest\\","A:\\documents\\\xed\xa0\x80\\nest\\","A:\\documents\\\xe2\x80\xae\\nest\\","B:\\documents\\nest\\"};
  for(unsigned i=0;i<sizeof(good)/sizeof(*good);i++){struct pnns_context fresh={0};assert(!pnns_bind(&fresh,&api,good[i],17,lease,0));assert(!strcmp(fresh.root,good[i]));}
  for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){struct pnns_context fresh={0};assert(pnns_bind(&fresh,&api,bad[i],17,lease,0)==PNNEST_INVALID&&!fresh.api&&!fresh.epoch);}
  assert(!opens&&!attrs&&!writes&&!renames&&!mkdirs);
 }
 else if(!strcmp(argv[1],"root-switch")){
  c.last_sequence=7;assert(!pnns_select_root(&c,"A:\\documents\\nest\\"));
  assert(!strcmp(c.root,"A:\\documents\\nest\\")&&c.last_sequence==7);
  assert(pnns_select_root(&c,"A:\\documents\\..\\")==PNNEST_INVALID);
  c.durable=1;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_BUSY);c.durable=0;
  c.tree_active=1;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_BUSY);c.tree_active=0;
  c.cursor_live=1;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_BUSY);c.cursor_live=0;
  c.fd=7;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_BUSY);c.fd=-1;
  lost=1;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_BUSY);lost=0;
  c.state=PNNS_FAULT;assert(pnns_select_root(&c,"A:\\documents\\")==PNNEST_IO);
  assert(!strcmp(c.root,"A:\\documents\\nest\\")&&c.last_sequence==7&&!opens&&!writes&&!renames);
 }
 else if(!strcmp(argv[1],"tree")){strcpy(q.name,"章节 甲");q.total=2;assert(!run(PNNS_TREE_BEGIN)&&pnns_blocks_storage(&c));q.total=0;strcpy(q.name,"子目录");assert(!run(PNNS_TREE_MKDIR));strcpy(q.name,"子目录/笔记 1.tns");q.total=3;assert(!run(PNNS_BEGIN));q.total=0;write_all(3);assert(!verify());assert(!run(PNNS_PUBLISH));assert(verify()==PNNEST_PENDING_DURABILITY&&pnns_blocks_storage(&c));assert(run(PNNS_TREE_PUBLISH)==PNNEST_PENDING_DURABILITY&&!pnns_blocks_storage(&c)&&mkdirs==2&&renames==2);}
 else if(!strcmp(argv[1],"tree-empty")){strcpy(q.name,"empty");assert(!run(PNNS_TREE_BEGIN));assert(run(PNNS_TREE_PUBLISH)==PNNEST_PENDING_DURABILITY&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"tree-incomplete")){strcpy(q.name,"incomplete");q.total=1;assert(!run(PNNS_TREE_BEGIN));q.total=0;assert(run(PNNS_TREE_PUBLISH)==PNNEST_INVALID&&pnns_blocks_storage(&c));assert(run(PNNS_TREE_CANCEL)==PNNEST_CANCELLED&&!pnns_blocks_storage(&c)&&!renames);}
 else if(!strcmp(argv[1],"tree-path")){strcpy(q.name,"invalid");assert(!run(PNNS_TREE_BEGIN));strcpy(q.name,"../escape");assert(run(PNNS_TREE_MKDIR)==PNNEST_INVALID);assert(run(PNNS_TREE_PUBLISH)==PNNEST_INVALID);assert(run(PNNS_TREE_CANCEL)==PNNEST_CANCELLED&&mkdirs==1);}
 else if(!strcmp(argv[1],"tree-conflict")){existing=1;strcpy(q.name,"existing");assert(run(PNNS_TREE_BEGIN)==PNNEST_CONFLICT&&attrs==1&&!finds&&!findcloses&&!mkdirs&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"tree-preflight-error")){mode=2;strcpy(q.name,"existing");assert(run(PNNS_TREE_BEGIN)==PNNEST_IO&&attrs==1&&!finds&&!findcloses&&!mkdirs);assert(run(PNNS_TREE_CANCEL)==PNNEST_IO);}
 else if(!strcmp(argv[1],"tree-lease")){existing=1;mode=3;strcpy(q.name,"existing");assert(run(PNNS_TREE_BEGIN)==PNNEST_BUSY&&attrs==1&&!finds&&!findcloses&&!mkdirs);}
 else if(!strcmp(argv[1],"tree-cancel")){strcpy(q.name,"cancel");q.total=1;assert(!run(PNNS_TREE_BEGIN));q.total=0;strcpy(q.name,"partial");assert(!run(PNNS_BEGIN));assert(run(PNNS_TREE_CANCEL)==PNNEST_CANCELLED&&closes==1&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"tree-race")){strcpy(q.name,"race");assert(!run(PNNS_TREE_BEGIN));existing=1;assert(run(PNNS_TREE_PUBLISH)==PNNEST_CONFLICT&&pnns_blocks_storage(&c));assert(run(PNNS_TREE_CANCEL)==PNNEST_CANCELLED&&!pnns_blocks_storage(&c));}
 else if(!strcmp(argv[1],"capacity-low")){capacity_result=PNNEST_NO_SPACE;strcpy(q.name,"large");q.total=1024;assert(run(PNNS_BEGIN)==PNNEST_NO_SPACE&&!opens&&!mkdirs&&!writes&&c.state!=PNNS_FAULT);q.offset=1024;q.bytes=1;q.total=1;assert(run(PNNS_TREE_BEGIN)==PNNEST_NO_SPACE&&!opens&&!mkdirs&&!writes);}
 else if(!strcmp(argv[1],"capacity-error")){capacity_result=PNNEST_IO;strcpy(q.name,"large");assert(run(PNNS_BEGIN)==PNNEST_IO&&!opens&&!mkdirs&&!writes&&c.state==PNNS_FAULT);}
 else if(!strcmp(argv[1],"capacity-query")){q.offset=1;q.bytes=1024;q.total=1;assert(!run(PNNS_CAPACITY)&&!opens&&!mkdirs&&!writes);}
 else if(!strcmp(argv[1],"recover-complete")){recovery(2301);write_all(2301);assert(!verify()&&c.state==PNNS_COMPLETE&&q.source_delete_allowed&&adoptions==1&&closes==1&&!writes&&!renames);assert(!run(PNNS_FINISH)&&!c.durable&&c.state==PNNS_IDLE);}
 else if(!strcmp(argv[1],"recover-empty")){recovery(0);assert(!verify()&&adoptions==1&&!writes&&q.source_delete_allowed);}
 else if(!strcmp(argv[1],"recover-different")){recovery(3);q.bytes=3;q.data[0]=0;q.data[1]=31;q.data[2]=63;assert(run(PNNS_WRITE)==PNNEST_CONFLICT&&!adoptions&&!writes&&!q.source_delete_allowed);q.bytes=0;assert(run(PNNS_CANCEL)==PNNEST_CANCELLED&&closes==1&&!c.durable);}
 else if(!strcmp(argv[1],"recover-low-space")){recovery(3);write_all(3);adopt_result=PNNEST_NO_SPACE;assert(verify()==PNNEST_NO_SPACE&&adoptions==1&&!q.source_delete_allowed&&!writes);assert(run(PNNS_CANCEL)==PNNEST_CANCELLED&&closes==1&&!c.durable);}
 else if(!strcmp(argv[1],"recover-lease")){recovery(3);write_all(3);lost=1;assert(verify()==PNNEST_BUSY&&!adoptions&&!writes&&!closes&&!q.source_delete_allowed);}
 else if(!strcmp(argv[1],"recover-no-intent")){recovery(3);assert(run(PNNS_CANCEL)==PNNEST_CANCELLED);journal_pending=0;q.total=3;strcpy(q.name,"output.txt");unsigned before=opens;assert(run(PNNS_REOPEN)==PNNEST_CONFLICT&&opens==before&&!adoptions&&!writes);}
 else if(!strcmp(argv[1],"restart-phase1")||!strcmp(argv[1],"restart-phase2")){
  restart(2301,argv[1][13]=='1'?1:2);write_all(2301);assert(!verify()&&c.state==PNNS_SEALED&&ready_calls==1&&!publication_calls&&!q.source_delete_allowed);
  assert(!run(PNNS_PUBLISH));assert(!verify()&&c.state==PNNS_COMPLETE&&q.source_delete_allowed&&publication_calls==1);assert(!run(PNNS_FINISH));
 }
 else if(!strcmp(argv[1],"restart-collisions")){old_temp_collisions=3;restart(0,1);assert(opens==4&&!writes&&!renames&&!ready_calls);assert(!verify()&&ready_calls==1&&!q.source_delete_allowed);}
 else if(!strcmp(argv[1],"restart-no-space")){attach_journal();journal_pending=1;journal_phase=1;capacity_result=PNNEST_NO_SPACE;strcpy(q.name,"output.txt");q.total=3;assert(run(PNNS_REOPEN)==PNNEST_NO_SPACE&&!opens&&!writes&&!renames&&!ready_calls&&!q.source_delete_allowed);}
 else if(!strcmp(argv[1],"restart-published-missing")){attach_journal();journal_pending=1;journal_phase=3;strcpy(q.name,"output.txt");q.total=3;assert(run(PNNS_REOPEN)==PNNEST_CONFLICT&&!opens&&!writes&&!renames&&!ready_calls);}
 else if(!strcmp(argv[1],"restart-temp-limit")){attach_journal();journal_pending=1;journal_phase=1;mode=1;strcpy(q.name,"output.txt");q.total=3;assert(run(PNNS_REOPEN)==PNNEST_LIMIT&&opens==16&&!writes&&!renames&&!ready_calls);}
 else if(!strcmp(argv[1],"restart-digest-differs")){restart(3,2);write_all(3);adopt_result=PNNEST_CONFLICT;assert(verify()==PNNEST_CONFLICT&&ready_calls==1&&!renames&&!q.source_delete_allowed);assert(run(PNNS_CANCEL)==PNNEST_CANCELLED&&!c.recovery);}
 else if(!strcmp(argv[1],"restart-readback-corrupt")){restart(3,1);write_all(3);corrupt=1;assert(verify()==PNNEST_CORRUPT&&!ready_calls&&!renames&&!q.source_delete_allowed);}
 else if(!strcmp(argv[1],"tree-recover-subset")){
  attach_journal();journal_pending=existing=regular_existing=tree_published=1;strcpy(q.name,"tree");q.total=1;q.bytes=1;q.offset=3;
  assert(!run(PNNS_TREE_REOPEN)&&c.tree_active&&c.recovery==3&&!c.durable&&!writes&&!mkdirs);
  size=3;file[0]=0;file[1]=31;file[2]=62;strcpy(q.name,"remaining.tns");q.total=3;q.offset=q.bytes=0;
  assert(!run(PNNS_BEGIN)&&c.state==PNNS_COMPARING);q.total=0;write_all(3);assert(verify()==PNNEST_PENDING_DURABILITY&&c.tree_completed==1&&!adoptions&&!writes&&!renames&&!q.source_delete_allowed);
  memset(q.data,0x37,32);assert(!run(PNNS_TREE_ADOPT)&&adoptions==1&&q.source_delete_allowed&&!pnns_blocks_storage(&c));assert(!run(PNNS_FINISH));
 }
 else if(!strcmp(argv[1],"tree-restart-empty")){attach_journal();journal_pending=1;journal_phase=2;strcpy(q.name,"empty");assert(!run(PNNS_TREE_REOPEN)&&c.recovery==2&&mkdirs==1&&!ready_calls);assert(!run(PNNS_TREE_PUBLISH)&&ready_calls==1&&publication_calls==1&&q.source_delete_allowed);}
 else if(!strcmp(argv[1],"tree-recover-incomplete")){attach_journal();journal_pending=existing=regular_existing=tree_published=1;strcpy(q.name,"tree");q.total=2;assert(!run(PNNS_TREE_REOPEN));q.total=0;assert(run(PNNS_TREE_ADOPT)==PNNEST_INVALID&&!adoptions&&!q.source_delete_allowed&&!writes&&!mkdirs);assert(run(PNNS_TREE_CANCEL)==PNNEST_CANCELLED);}
 else return 2;
 puts("ok");return 0;
}

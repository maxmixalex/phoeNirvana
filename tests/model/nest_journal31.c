/* SPDX-License-Identifier: MIT — bounded callback fault tests, not native I/O. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pn_nest_journal31.h"
static struct pnnj31 journal;
struct item {unsigned present,bytes;unsigned char data[545];};
static struct item files[80];
static char keys[4][256];
struct handle {unsigned live,index,pos,written;};
static struct handle handles[16];
static unsigned writes,commits,unlinks,barriers,opens,closes;
static int lost,bad_commit,bad_remove,attribute_error,source_removed,bad_barrier;
static const uint8_t uuid[16]={1,2,3},stamp[16]={17,5,9},hash[32]={34,66,99};
static int lease(void*o,uint32_t e){(void)o;return lost||e!=17;}
static unsigned index_of(const char*p){size_t n=strlen(p);assert(n>5&&!strcmp(p+n-4,".jrn"));char c=p[n-5];unsigned i=(unsigned)(c>='a'?c-'a'+4:c-'0');assert(i<20);
 for(unsigned bank=0;bank<4;bank++){
  if(!keys[bank][0]){memcpy(keys[bank],p,n-5);keys[bank][n-5]=0;}
  if(strlen(keys[bank])==n-5&&!memcmp(keys[bank],p,n-5))return bank*20+i;
 }
 assert(0);return 0;
}
static int32_t attributes(uint8_t*a,const char*p){unsigned i=index_of(p);if(attribute_error)return -55;*a=32;return files[i].present?0:-3024;}
static int32_t open_file(uint32_t unused,const char*p,uint32_t flags,uint32_t mode){
 assert(!unused&&mode==0x100);unsigned i=index_of(p);
 if(flags){assert(flags==0x502);if(files[i].present)return -3025;files[i].present=1;files[i].bytes=0;}
 else if(!files[i].present)return -3024;
 for(unsigned f=0;f<16;f++)if(!handles[f].live){handles[f]=(struct handle){1,i,0,0};++opens;return (int32_t)f;}
 return -55;
}
static int32_t read_file(int32_t fd,void*out,uint32_t n){assert(fd>=0&&fd<16&&handles[fd].live);struct handle*h=&handles[fd];struct item*f=&files[h->index];if(n>f->bytes-h->pos)n=f->bytes-h->pos;memcpy(out,f->data+h->pos,n);h->pos+=n;return (int32_t)n;}
static int32_t write_file(int32_t fd,const void*in,uint32_t n){assert(fd>=0&&fd<16&&handles[fd].live&&n==544);struct handle*h=&handles[fd];struct item*f=&files[h->index];memcpy(f->data,in,n);f->bytes=n;h->pos=n;h->written=1;++writes;return (int32_t)n;}
static int32_t close_file(int32_t fd){assert(fd>=0&&fd<16&&handles[fd].live);handles[fd].live=0;++closes;return 0;}
static int32_t unlink_file(const char*p){unsigned i=index_of(p);++unlinks;if((int)unlinks==bad_remove){files[i].present=0;return -55;}assert(files[i].present);files[i].present=0;return 0;}
static int commit(void*o,int32_t fd){(void)o;assert(fd>=0&&fd<16&&handles[fd].live&&handles[fd].written);assert(journal.reader==-1);++commits;if(bad_commit==2)lost=1;return bad_commit==1?-6102:0;}
static int barrier(void*o){(void)o;assert(source_removed);++barriers;return (int)barriers==bad_barrier?PNNEST_IO:0;}
static const struct pnns_api api={.open=open_file,.read=read_file,.write=write_file,.close=close_file,.attributes=attributes,.unlink=unlink_file};
static void bind(void){memset(&journal,0,sizeof journal);memset(handles,0,sizeof handles);assert(!pnnj31_bind(&journal,&api,"A:\\documents\\工具 Apps\\nest\\",uuid,17,lease,commit,barrier,0));}
static int begin(unsigned seq,unsigned bytes){return pnnj31_begin(&journal,"笔记 甲.tns",2,1,bytes,1,seq,stamp);}
static void ready(unsigned phase){assert(!begin(5,8192));for(unsigned i=2;i<=phase;i++)assert(!pnnj31_phase(&journal,i,hash));}
int main(int argc,char**argv){assert(argc==2);bind();
 if(!strcmp(argv[1],"probe")){assert(!begin(0,8192)&&!writes&&!commits&&!opens&&!journal.active);}
 else if(!strcmp(argv[1],"normal")){ready(3);assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);source_removed=1;assert(!pnnj31_phase(&journal,4,hash));assert(!pnnj31_finish(&journal));assert(writes==4&&commits==4&&unlinks==4&&barriers==2&&opens==closes&&!journal.active);assert(!begin(6,8192));}
 else if(!strncmp(argv[1],"restart",7)){unsigned p=(unsigned)(argv[1][7]-'0');assert(p>=1&&p<=4);ready(p);unsigned before=writes;bind();assert(begin(5,8192)==PNNEST_PENDING_DURABILITY&&journal.phase==p&&!journal.active&&writes==before&&!unlinks);assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);}
 else if(!strcmp(argv[1],"changed-source")){ready(3);bind();assert(begin(5,8193)==PNNEST_CONFLICT&&!journal.active&&!journal.faulted&&!unlinks);}
 else if(!strcmp(argv[1],"torn")){ready(3);files[2].bytes=543;bind();assert(begin(5,8192)==PNNEST_CORRUPT&&journal.faulted&&!unlinks);}
 else if(!strcmp(argv[1],"trailing")){ready(3);files[2].bytes=545;bind();assert(begin(5,8192)==PNNEST_CORRUPT&&journal.faulted&&!unlinks);}
 else if(!strcmp(argv[1],"checksum")){ready(3);files[2].data[128]^=1;bind();assert(begin(5,8192)==PNNEST_CORRUPT&&journal.faulted&&!unlinks);}
 else if(!strcmp(argv[1],"gap")){ready(3);files[1].present=0;bind();assert(begin(5,8192)==PNNEST_CORRUPT&&journal.faulted&&!unlinks);}
 else if(!strcmp(argv[1],"error-not-absence")){attribute_error=1;assert(begin(5,8192)==PNNEST_IO&&journal.faulted&&!writes&&!unlinks);}
 else if(!strcmp(argv[1],"flush-failed")){ready(2);bad_commit=1;assert(pnnj31_phase(&journal,3,hash)==PNNEST_IO&&journal.faulted&&journal.phase==2&&journal.writer>=0&&!unlinks);assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);}
 else if(!strcmp(argv[1],"lease-lost")){ready(2);bad_commit=2;unsigned before=closes;assert(pnnj31_phase(&journal,3,hash)==PNNEST_BUSY&&journal.faulted&&closes==before+1&&!unlinks);}
 else if(!strcmp(argv[1],"after-delete-error")){ready(4);source_removed=1;bad_remove=2;assert(pnnj31_finish(&journal)==PNNEST_IO&&journal.faulted&&unlinks==2&&!barriers);bind();assert(begin(5,8192)==PNNEST_CORRUPT&&journal.faulted&&!journal.active);bind();bad_remove=0;assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_PENDING_DURABILITY&&journal.cleanup_only&&!journal.active);assert(!pnnj31_adopt(&journal,hash,stamp));assert(!pnnj31_finish(&journal)&&!files[3].present);}
 else if(!strncmp(argv[1],"adopt",5)&&argv[1][5]>='1'&&argv[1][5]<='4'&&!argv[1][6]){unsigned p=(unsigned)(argv[1][5]-'0');ready(p);bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY&&!journal.active);uint8_t fresh[16]={22,9,4};assert(!pnnj31_adopt(&journal,hash,fresh)&&journal.active&&journal.authorization_mask==1);for(unsigned i=p+1;i<=4;i++)assert(!pnnj31_phase(&journal,i,hash));source_removed=1;assert(!pnnj31_finish(&journal)&&!files[4].present&&unlinks==5&&barriers==2);}
 else if(!strcmp(argv[1],"adopt-mismatch")){ready(3);bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY);uint8_t wrong[32]={1};unsigned before=writes;assert(pnnj31_adopt(&journal,wrong,stamp)==PNNEST_CONFLICT&&!journal.active&&writes==before&&!unlinks);}
 else if(!strcmp(argv[1],"adopt-torn-auth")){ready(3);files[4].present=1;files[4].bytes=73;bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY);assert(!pnnj31_adopt(&journal,hash,stamp)&&journal.authorization_mask==2&&files[4].bytes==73);source_removed=1;assert(!pnnj31_phase(&journal,4,hash)&&!pnnj31_finish(&journal)&&files[4].present&&!files[5].present&&unlinks==5);}
 else if(!strcmp(argv[1],"adopt-again")){ready(3);bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY);assert(!pnnj31_adopt(&journal,hash,stamp));bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY&&!journal.active);assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);uint8_t fresh[16]={23,4,1};assert(!pnnj31_adopt(&journal,hash,fresh)&&journal.authorization_mask==3);source_removed=1;assert(!pnnj31_phase(&journal,4,hash)&&!pnnj31_finish(&journal)&&unlinks==6&&!files[4].present&&!files[5].present);}
 else if(!strcmp(argv[1],"adopt-full")){ready(3);for(unsigned i=4;i<20;i++)files[i].present=1;bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY);unsigned before=writes;assert(pnnj31_adopt(&journal,hash,stamp)==PNNEST_LIMIT&&!journal.active&&writes==before&&!unlinks);}
 else if(!strcmp(argv[1],"no-phase-skip")){ready(1);assert(pnnj31_phase(&journal,3,hash)==PNNEST_INVALID&&writes==1&&!unlinks);}
 else if(!strcmp(argv[1],"different-digest")){uint8_t changed[32]={1};ready(2);assert(pnnj31_phase(&journal,3,changed)==PNNEST_INVALID&&writes==2&&!unlinks);}
 else if(!strcmp(argv[1],"cancel")){ready(2);assert(pnnj31_cancel(&journal)==PNNEST_PENDING_DURABILITY&&!journal.active);assert(begin(6,8192)==PNNEST_PENDING_DURABILITY&&!unlinks&&writes==2);}
 else if(!strcmp(argv[1],"inspect-tree-subset")){
  assert(!pnnj31_begin(&journal,"tree",1,2,8192,5,7,stamp));assert(!pnnj31_phase(&journal,2,hash)&&!pnnj31_phase(&journal,3,hash));bind();
  assert(pnnj31_begin(&journal,"tree",1,2,4096,3,0,stamp)==PNNEST_CONFLICT&&!journal.active);bind();unsigned before=writes;
  assert(pnnj31_inspect(&journal,"tree",1,2)==PNNEST_PENDING_DURABILITY&&journal.entries==5&&journal.bytes==8192&&journal.phase==3&&!journal.active&&writes==before&&!unlinks);
  assert(pnnj31_finish(&journal)==PNNEST_INVALID);assert(!pnnj31_adopt(&journal,hash,stamp)&&journal.active);
 }
 else if(!strcmp(argv[1],"inspect-absent")){assert(!pnnj31_inspect(&journal,"empty",2,2)&&!journal.active&&!journal.phase&&!writes&&!unlinks);}
 else if(!strcmp(argv[1],"inspect-wrong-kind")){ready(3);bind();assert(pnnj31_inspect(&journal,"笔记 甲.tns",2,2)==PNNEST_CONFLICT&&!journal.active&&!unlinks);}
 else if(!strcmp(argv[1],"inspect-corrupt")){ready(3);files[1].data[24]^=1;bind();assert(pnnj31_inspect(&journal,"笔记 甲.tns",2,1)==PNNEST_CORRUPT&&journal.faulted&&!journal.active&&!unlinks);}
 else if(!strcmp(argv[1],"early-adopt-ready-only")){ready(1);bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY);assert(!pnnj31_adopt(&journal,hash,stamp)&&!pnnj31_phase(&journal,2,hash));assert(journal.phase==2&&pnnj31_phase(&journal,4,hash)==PNNEST_INVALID&&pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);}
 else if(!strncmp(argv[1],"completed-hole",14)){
  unsigned hole=(unsigned)(argv[1][14]-'0');assert(hole<3);ready(4);files[hole].present=0;bind();unsigned before=writes;
  assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_PENDING_DURABILITY&&journal.cleanup_only&&!journal.active&&writes==before&&!unlinks);
  assert(pnnj31_finish(&journal)==PNNEST_INVALID);assert(!pnnj31_adopt(&journal,hash,stamp));
  assert(pnnj31_phase(&journal,4,hash)==PNNEST_INVALID);source_removed=1;
  assert(!pnnj31_finish(&journal)&&!files[3].present&&unlinks==4&&barriers==2);
 }
 else if(!strcmp(argv[1],"completed-corrupt-slot")){
  ready(4);files[0].present=0;files[1].data[160]^=1;bind();
  assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_CORRUPT&&!journal.active&&!unlinks);
 }
 else if(!strcmp(argv[1],"completed-corrupt-marker")){
  ready(4);files[0].present=0;files[3].data[96]^=1;bind();
  assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_CORRUPT&&!journal.active&&!unlinks);
 }
 else if(!strcmp(argv[1],"completed-io")){
  ready(4);bind();attribute_error=1;assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_IO&&!journal.active&&!unlinks);
 }
 else if(!strcmp(argv[1],"completed-barrier-cut")){
  ready(4);source_removed=1;bad_barrier=1;assert(pnnj31_finish(&journal)==PNNEST_IO&&files[3].present&&unlinks==3);
  bind();bad_barrier=0;assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_PENDING_DURABILITY&&!journal.active);
  assert(!pnnj31_adopt(&journal,hash,stamp)&&!pnnj31_finish(&journal)&&!files[3].present);
 }
 else if(!strcmp(argv[1],"discover-completed")||!strcmp(argv[1],"discover-published")||!strcmp(argv[1],"discover-wrong-name")){
  int completed=!strcmp(argv[1],"discover-completed");ready(completed?4:3);char file[81];
  const char*base=journal.base+strlen(journal.root)-5;memcpy(file,base,75);memcpy(file+75,completed?"3.jrn":"0.jrn",6);
  if(!strcmp(argv[1],"discover-wrong-name")){
   file[10]=file[10]=='0'?'1':'0';char path[256];
   snprintf(path,sizeof path,"%.*s%s",(int)strlen(journal.root)-5,journal.root,file);
   files[index_of(path)]=files[0];
  }
  bind();unsigned before=writes;int rc=pnnj31_discover(&journal,file,2);
  assert(rc==(!strcmp(argv[1],"discover-wrong-name")?PNNEST_CORRUPT:PNNEST_PENDING_DURABILITY));
  assert(!journal.active&&writes==before&&!unlinks);
 }
 else if(!strcmp(argv[1],"routes-separated")){
  ready(3);uint8_t roots[32];memcpy(roots,journal.roots,32);assert(!files[0].data[28]);
  bind();assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));
  assert(!begin(0,8192)&&!journal.phase&&memcmp(roots,journal.roots,32));
  assert(!begin(6,8192));assert(files[20].data[28]==1&&files[0].present);
  assert(pnnj31_select_route(&journal,2,"A:\\documents\\")==PNNEST_BUSY);
  assert(pnnj31_cancel(&journal)==PNNEST_PENDING_DURABILITY);
  assert(!pnnj31_select_route(&journal,2,"A:\\documents\\")&&!journal.phase&&!journal.direction);
  assert(!begin(7,8192)&&files[40].data[28]==2);
  bind();assert(begin(0,8192)==PNNEST_PENDING_DURABILITY&&journal.phase==3&&!journal.active);
  assert(!memcmp(roots,journal.roots,32)&&!unlinks);
 }
 else if(!strcmp(argv[1],"route-recovery-proof")){
  assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));ready(3);
  char file[81];const char*base=journal.base+strlen(journal.root)-5;memcpy(file,base,75);memcpy(file+75,"0.jrn",6);
  bind();assert(!pnnj31_discover(&journal,file,2)&&!journal.phase&&!journal.active);
  assert(!pnnj31_select_route(&journal,2,"A:\\documents\\"));assert(!pnnj31_discover(&journal,file,2));
  assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));
  assert(pnnj31_discover(&journal,file,2)==PNNEST_PENDING_DURABILITY&&journal.phase==3&&!journal.active);
  assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);
  assert(!pnnj31_select_route(&journal,2,"A:\\documents\\"));
  assert(pnnj31_adopt(&journal,hash,stamp)==PNNEST_INVALID&&!journal.active&&!unlinks);
  assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));
  assert(begin(0,8192)==PNNEST_PENDING_DURABILITY&&!journal.active);
  assert(!pnnj31_adopt(&journal,hash,stamp)&&journal.active);
  source_removed=1;assert(!pnnj31_phase(&journal,4,hash)&&!pnnj31_finish(&journal));
 }
 else if(!strcmp(argv[1],"route1-double-interruption")){
  assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));ready(3);
  /* Restart with the published target intact but without any old live grant. */
  bind();assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));
  assert(begin(0,8192)==PNNEST_PENDING_DURABILITY&&journal.phase==3&&!journal.active);
  assert(pnnj31_finish(&journal)==PNNEST_INVALID&&!unlinks);
  uint8_t fresh[16]={42,1};assert(!pnnj31_adopt(&journal,hash,fresh));
  source_removed=1;assert(!pnnj31_phase(&journal,4,hash));
  /* The cleanup callback removed two early slots before losing its reply. */
  bad_remove=3;assert(pnnj31_finish(&journal)==PNNEST_IO&&journal.faulted);
  assert(files[3].present&&!files[0].present&&!files[1].present&&!barriers);
  bind();bad_remove=0;assert(!pnnj31_select_route(&journal,1,"A:\\documents\\"));
  assert(pnnj31_inspect_completed(&journal,"笔记 甲.tns",2,1)==PNNEST_PENDING_DURABILITY);
  assert(journal.cleanup_only&&!journal.active&&pnnj31_finish(&journal)==PNNEST_INVALID);
  fresh[0]++;assert(!pnnj31_adopt(&journal,hash,fresh)&&!pnnj31_finish(&journal));
  assert(!files[3].present&&barriers==2&&opens==closes&&!journal.active);
 }
 else if(!strcmp(argv[1],"route-invalid")){
  assert(pnnj31_select_route(&journal,3,"A:\\documents\\")==PNNEST_INVALID);
  assert(pnnj31_select_route(&journal,1,"bad")==PNNEST_INVALID);
  journal.reader=0;assert(pnnj31_select_route(&journal,1,"A:\\documents\\")==PNNEST_BUSY);
  journal.reader=-1;lost=1;assert(pnnj31_select_route(&journal,1,"A:\\documents\\")==PNNEST_BUSY);
  assert(!writes&&!unlinks&&!journal.route);
 }
 else return 2;
 puts("ok");return 0;
}

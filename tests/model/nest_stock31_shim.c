/* SPDX-License-Identifier: MIT — synthetic callback fault tests. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pn_nest_stock31.h"
static struct pnns_context c;
static struct pnns_request q;
static unsigned char file[4096],published[4096];
static unsigned size,pos,closes,opens,writes,renames,seq,mkdirs,finds,findcloses,attrs;
static int lost,mode,existing,close_bad,short_write,corrupt,capacity_result;
static int lease(void*o,uint32_t e){(void)o;return lost||e!=17;}
static int32_t op(uint32_t x,const char*p,uint32_t flags,uint32_t access){
 assert(x==0&&access==0x100&&strstr(p,"A:\\documents\\")==p);opens++;
 if(flags){assert(flags==0x502);if(mode==1)return -3025;size=0;}else {assert(flags==0);if(mode==2)return -55;if(!existing&&!renames)return -3024;}
 pos=0;return 7;
}
static int32_t rd(int32_t f,void*b,uint32_t n){assert(f==7&&n<=1024);if(n>size-pos)n=size-pos;memcpy(b,file+pos,n);if(corrupt&&n)((unsigned char*)b)[0]^=1;pos+=n;return (int32_t)n;}
static int32_t wr(int32_t f,const void*b,uint32_t n){assert(f==7&&n<=1024);writes++;if(short_write)--n;memcpy(file+pos,b,n);pos+=n;size=pos;return (int32_t)n;}
static int32_t seek(int32_t f,int32_t o,uint32_t w){assert(f==7&&!o&&!w);pos=0;return 0;}
static int32_t flush(int32_t f){assert(f==7);return 0;}
static int32_t close_file(int32_t f){assert(f==7);closes++;return close_bad?-3:0;}
static int32_t rename_file(const char*a,const char*b){assert(strstr(a,".pnnest-")&&strstr(b,"A:\\documents\\")==b);renames++;if(existing)return -3025;memcpy(published,file,size);return 0;}
static int32_t mkdir_file(const char*p){assert(strstr(p,"A:\\documents\\.pnnest-")==p);mkdirs++;return 0;}
static int32_t first(void*p,const char*n){(void)p;assert(strstr(n,"A:\\documents\\")==n);finds++;if(mode==3)lost=1;return existing?0:-3024;}
static int32_t end(void*p){(void)p;findcloses++;return close_bad?-3:0;}
static int32_t attributes(uint8_t*a,const char*p){assert(strstr(p,"A:\\documents\\")==p);attrs++;if(mode==3)lost=1;if(mode==2)return -55;*a=existing?0x30:0;return existing?0:-3024;}
static int capacity_check(const char*p,uint32_t bytes,uint32_t files,uint32_t dirs){assert(!strcmp(p,"A:\\documents\\")&&bytes<=0x7fffffffu&&files+dirs<=128);return capacity_result;}
static const struct pnns_api api={op,rd,wr,seek,flush,close_file,rename_file,mkdir_file,first,end,attributes,capacity_check};
static void reset(void){memset(&c,0,sizeof c);memset(&q,0,sizeof q);memset(file,0,sizeof file);memset(published,0,sizeof published);size=pos=closes=opens=writes=renames=seq=mkdirs=finds=findcloses=attrs=0;lost=mode=existing=close_bad=short_write=corrupt=0;assert(!pnns_bind(&c,&api,"A:\\documents\\",17,lease,0));}
static int run(unsigned op){q.operation=op;q.sequence=++seq;int rc=pnns_request(&c,&q);assert(q.status==rc&&!q.source_delete_allowed);return rc;}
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
 else return 2;
 puts("ok");return 0;
}

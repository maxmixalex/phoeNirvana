/* SPDX-License-Identifier: MIT */
#include "pn_nest_tree.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
struct row {const char *parent,*name;unsigned kind,bytes;};
static struct row rows[]={
 {"项目 甲",".",PNNEST_DIRECTORY,0},{"项目 甲","..",PNNEST_DIRECTORY,0},
 {"项目 甲","第一节",PNNEST_DIRECTORY,0},{"项目 甲","user notes.tns",PNNEST_REGULAR,2301},
 {"项目 甲/第一节",".",PNNEST_DIRECTORY,0},{"项目 甲/第一节","..",PNNEST_DIRECTORY,0},
 {"项目 甲/第一节","中文笔记.tns",PNNEST_REGULAR,77},
 {"项目 甲/第一节","空目录",PNNEST_DIRECTORY,0}};
static unsigned reads,writes,polls,fail_at;static int invalid,changed,limit;
static int next(void*unused,const char*dir,unsigned index,char*name,unsigned*kind,unsigned*bytes){
 (void)unused;++reads;if(limit){sprintf(name,"file%u.tns",index);*kind=PNNEST_REGULAR;*bytes=1;return 0;}
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)if(!strcmp(rows[i].parent,dir)){
  if(index--==0){strcpy(name,invalid&&i==6?"../foreign.tns":rows[i].name);*kind=rows[i].kind;*bytes=rows[i].bytes+(changed&&i==6);return 0;}}
 return PNNEST_ABSENT;
}
static int poll(void*unused){(void)unused;return fail_at&&++polls>=fail_at?PNNEST_CANCELLED:0;}
static int admit(void*unused,const char*path,unsigned kind,unsigned bytes){(void)unused;(void)bytes;assert(pnnest_path_valid(path));assert(kind==1||kind==2);return 0;}
static int directory(void*unused,const char*path){(void)unused;assert(!strcmp(path,"项目 甲/第一节")||!strcmp(path,"项目 甲/第一节/空目录"));++writes;return 0;}
static int file(void*unused,const char*path,unsigned bytes){(void)unused;assert((!strcmp(path,"项目 甲/user notes.tns")&&bytes==2301)||(!strcmp(path,"项目 甲/第一节/中文笔记.tns")&&bytes==77));++writes;return 0;}
int main(void){
 const struct pnnest_tree_ops ops={next,poll,admit,directory,file};struct pnnest_tree tree={0};
 assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",0));assert(!writes&&tree.entries==5&&tree.files==2&&tree.directories==3&&tree.bytes==2378);
 unsigned calls=tree.calls;unsigned char inventory[32];memcpy(inventory,tree.inventory,32);
 assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",1));assert(writes==4&&!memcmp(inventory,tree.inventory,32));
 changed=1;assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",0));assert(memcmp(inventory,tree.inventory,32));changed=0;
 invalid=1;writes=0;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_UNSUPPORTED&&!writes);invalid=0;
 for(unsigned i=1;i<=calls;i++){writes=polls=0;fail_at=i;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_CANCELLED&&!writes);}fail_at=0;
 limit=1;writes=0;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_LIMIT&&!writes);
 printf("{\"passed\":true,\"tree_context_bytes\":%zu,\"preflight_mutations\":0,\"cancel_boundaries\":%u}\n",sizeof(tree),calls);return 0;
}

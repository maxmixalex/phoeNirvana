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
static unsigned removed[sizeof(rows)/sizeof(rows[0])],root_removed,pruning,remove_fail;
static const char *delete_order[5];
static int next(void*unused,const char*dir,unsigned index,char*name,unsigned*kind,unsigned*bytes){
 (void)unused;++reads;if(limit){sprintf(name,"file%u.tns",index);*kind=PNNEST_REGULAR;*bytes=1;return 0;}
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)if(!removed[i]&&!strcmp(rows[i].parent,dir)){
  if(index--==0){strcpy(name,invalid&&i==6?"../foreign.tns":rows[i].name);*kind=rows[i].kind;*bytes=rows[i].bytes+(changed&&i==6);return 0;}}
 return PNNEST_ABSENT;
}
static int poll(void*unused){(void)unused;++polls;return fail_at&&polls>=fail_at?PNNEST_CANCELLED:0;}
static int admit(void*unused,const char*path,unsigned kind,unsigned bytes){(void)unused;(void)bytes;assert(pnnest_path_valid(path));assert(kind==1||kind==2);return 0;}
static int directory(void*unused,const char*path){(void)unused;assert(!strcmp(path,"项目 甲/第一节")||!strcmp(path,"项目 甲/第一节/空目录"));++writes;return 0;}
static int file(void*unused,const char*path,unsigned bytes){(void)unused;assert((!strcmp(path,"项目 甲/user notes.tns")&&bytes==2301)||(!strcmp(path,"项目 甲/第一节/中文笔记.tns")&&bytes==77));++writes;return 0;}
static int remove_entry(const char*path,unsigned kind,unsigned bytes){
 assert(pruning);
 if(remove_fail&&writes+1==remove_fail)return PNNEST_IO;
 if(kind==PNNEST_DIRECTORY){
  for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)
   if(!removed[i]&&!strcmp(rows[i].parent,path)&&strcmp(rows[i].name,".")&&strcmp(rows[i].name,".."))assert(!"directory removed before its children");
 }
 if(!strcmp(path,"项目 甲")){assert(kind==PNNEST_DIRECTORY);root_removed=1;delete_order[writes++]=path;return 0;}
 char actual[256];
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
  snprintf(actual,sizeof actual,"%s/%s",rows[i].parent,rows[i].name);
  if(!strcmp(actual,path)){assert(!removed[i]&&rows[i].kind==kind&&(kind==PNNEST_DIRECTORY||rows[i].bytes==bytes));
   removed[i]=1;delete_order[writes++]=rows[i].name;return 0;}
 }
 assert(!"unlisted source deletion");return PNNEST_IO;
}
static int prune_file(void*unused,const char*path,unsigned bytes){(void)unused;return remove_entry(path,PNNEST_REGULAR,bytes);}
static int prune_directory(void*unused,const char*path){(void)unused;return remove_entry(path,PNNEST_DIRECTORY,0);}
static void reset_prune(void){memset(removed,0,sizeof removed);root_removed=writes=polls=fail_at=remove_fail=0;pruning=1;}
int main(void){
 const struct pnnest_tree_ops ops={next,poll,admit,directory,file};struct pnnest_tree tree={0};
 assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",0));assert(!writes&&tree.entries==5&&tree.files==2&&tree.directories==3&&tree.bytes==2378);
 unsigned calls=tree.calls;unsigned char inventory[32];memcpy(inventory,tree.inventory,32);
 assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",1));assert(writes==4&&!memcmp(inventory,tree.inventory,32));
 changed=1;assert(!pnnest_tree_walk(&tree,&ops,0,"项目 甲",0));assert(memcmp(inventory,tree.inventory,32));changed=0;
 invalid=1;writes=0;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_UNSUPPORTED&&!writes);invalid=0;
 for(unsigned i=1;i<=calls;i++){writes=polls=0;fail_at=i;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_CANCELLED&&!writes);}fail_at=0;
 limit=1;writes=0;assert(pnnest_tree_walk(&tree,&ops,0,"项目 甲",0)==PNNEST_LIMIT&&!writes);
 limit=0;const struct pnnest_tree_ops prune={next,poll,admit,prune_directory,prune_file};
 reset_prune();assert(!pnnest_tree_prune(&tree,&prune,0,"项目 甲"));assert(root_removed&&writes==5);
 assert(!strcmp(delete_order[0],"中文笔记.tns")&&!strcmp(delete_order[1],"空目录")&&
        !strcmp(delete_order[2],"第一节")&&!strcmp(delete_order[3],"user notes.tns"));
 unsigned prune_polls=polls;
 for(unsigned i=1;i<=prune_polls;i++){reset_prune();fail_at=i;assert(pnnest_tree_prune(&tree,&prune,0,"项目 甲")==PNNEST_CANCELLED&&!root_removed);}
 for(unsigned i=1;i<=5;i++){reset_prune();remove_fail=i;assert(pnnest_tree_prune(&tree,&prune,0,"项目 甲")==PNNEST_IO&&writes==i-1&&!root_removed);}
 reset_prune();invalid=1;assert(pnnest_tree_prune(&tree,&prune,0,"项目 甲")==PNNEST_CONFLICT&&!writes);invalid=0;
 reset_prune();assert(pnnest_tree_prune(&tree,&prune,0,"项目 甲/第一节")==PNNEST_INVALID&&!writes);
 printf("{\"passed\":true,\"tree_context_bytes\":%zu,\"preflight_mutations\":0,\"cancel_boundaries\":%u,\"prune_cancel_boundaries\":%u,\"prune_io_boundaries\":5,\"postorder_and_shifting_cursor\":true}\n",sizeof(tree),calls,prune_polls);return 0;
}

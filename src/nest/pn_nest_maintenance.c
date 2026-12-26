/* SPDX-License-Identifier: MIT */
#include "pn_nest_maintenance.h"
static uint32_t length(const char*p){if(p)for(uint32_t n=0;n<256;n++)if(!p[n])return n;return 256;}
static uint8_t lower(uint8_t c){return c>='A'&&c<='Z'?(uint8_t)(c+32):c;}
static int prefix(const char*a,const char*b){while(*b)if(lower((uint8_t)*a++)!=lower((uint8_t)*b++))return 0;return 1;}
static int same(const char*a,const char*b){return length(a)==length(b)&&prefix(a,b);}
static void copy(void*p,const void*v,uint32_t n){uint8_t*q=p;const uint8_t*r=v;while(n--)*q++=*r++;}
static int name_valid(const char*p){uint32_t n=length(p);if(!n||n>=256)return 0;
 for(uint32_t i=0;i<n;i++){unsigned c=(uint8_t)p[i];if(c<32||c==127||c=='/'||c=='\\'||c==':'||c=='*'||c=='?')return 0;}return 1;}
static int enqueue(struct pnnm_work*w,const char*parent,const char*name,uint32_t private_root){
 uint32_t a=length(parent),b=length(name),separator=a&&parent[a-1]!='\\';
 if(!name_valid(name)||a+b+separator>=256)return PNNM_IO;
 if(w->queued>=PNNM_DIRECTORIES)return PNNM_LIMIT;
 char*p=w->paths[w->queued];copy(p,parent,a);if(separator)p[a++]='\\';copy(p+a,name,b+1);
 w->private_root[w->queued]=(uint8_t)private_root;++w->queued;return 0;
}
static int private_match(const struct pnnm_work*w,const char*name){static const char hex[]="0123456789abcdef";
 static const char start[]=".phoeNirvanaNest-";uint32_t n=sizeof(start)-1;
 if(!prefix(name,start)||length(name)!=n+35)return 0;
 /* Named disks share a template UUID. Host custody uses a queue-specific
  * prefix and retains the family and capacity. Check all same-size pending
  * transfers before a grow changes the capacity. */
 for(uint32_t i=0;i<28;i++){
    uint8_t c=lower((uint8_t)name[n+i]);
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;
 }
 for(uint32_t i=14;i<16;i++)if(lower((uint8_t)name[n+2*i])!=hex[w->uuid[i]>>4]||
    lower((uint8_t)name[n+2*i+1])!=hex[w->uuid[i]&15])return 0;
 return name[n+32]=='-'&&(name[n+33]=='1'||name[n+33]=='2')&&name[n+34]>='0'&&name[n+34]<='2';
}
static int root_visit(void*owner,const char*name,uint32_t kind,uint32_t bytes){
 struct pnnm_work*w=owner;(void)bytes;++w->entries;
 if(same(name,"documents")){if(kind!=2||w->documents)return PNNM_IO;w->documents=1;return enqueue(w,"A:\\",name,0);}
 if(private_match(w,name))return kind==2?enqueue(w,"A:\\",name,1):PNNM_PENDING;
 return 0;
}
static int visit(void*owner,const char*name,uint32_t kind,uint32_t bytes){
 struct pnnm_work*w=owner;++w->entries;
 if(same(name,".")||same(name,".."))return kind==2?0:PNNM_IO;
 if(!name_valid(name))return PNNM_IO;
 if(w->private_root[w->current]){
  /* A retired custody root retains its counter to prevent serial reuse. Any
   * transaction directory, partial initialization or unexpected member must
   * be resolved by the paired normal Launcher before disk-only archiving. */
  if(kind==1&&bytes==544&&(same(name,"owner")||same(name,"sequence0")||same(name,"sequence1")))return 0;
  return PNNM_PENDING;
 }
 if(prefix(name,".pnnest-")||prefix(name,".phoeNirvanaNest-"))return PNNM_PENDING;
 if(kind==2)return enqueue(w,w->paths[w->current],name,0);
 return kind==1?0:PNNM_IO;
}
int pnnm_check(struct pnnm_work*w,const uint8_t uuid[16],int(*scan)(const char*,pnnest_rel31_visit,void*)){
 if(!w||!uuid||!scan)return PNNM_IO;
 uint32_t any=0;for(uint32_t i=0;i<16;i++)any|=uuid[i];if(!any)return PNNM_IO;
 w->queued=w->current=w->documents=w->scanned=w->entries=0;copy(w->uuid,uuid,16);
 int rc=scan("A:\\",root_visit,w);if(rc)return rc;if(!w->documents)return PNNM_IO;
 for(w->current=0;w->current<w->queued;w->current++){
  rc=scan(w->paths[w->current],visit,w);if(rc)return rc;++w->scanned;
 }
 return 0;
}

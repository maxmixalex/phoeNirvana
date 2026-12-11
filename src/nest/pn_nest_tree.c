/* SPDX-License-Identifier: MIT */
#include "pn_nest_tree.h"
#include "pn_nest_sha256.h"
static uint32_t length(const char*s){for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static void copy(char*a,const char*b,uint32_t n){while(n--)*a++=*b++;}
int pnnest_tree_walk(struct pnnest_tree*c,const struct pnnest_tree_ops*o,void*owner,const char*root,int visit){
    if(!c||!o||!o->next||!o->poll||!o->admit||!o->directory||!o->file||
       !root||!pnnest_path_valid(root)||(visit!=0&&visit!=1))return PNNEST_INVALID;
    uint32_t n=length(root);for(uint32_t i=0;i<n;i++)if(root[i]=='/')return PNNEST_INVALID;
    copy(c->path,root,n+1);c->length[0]=n;c->cursor[0]=0;c->depth=0;
    c->entries=c->directories=1;c->files=c->bytes=c->calls=0;
    struct sha inventory;start(&inventory);update(&inventory,(const uint8_t*)root,n+1);
    for(;;){
        int rc=o->poll(owner);if(rc)return rc;
        if(++c->calls>512)return PNNEST_LIMIT;
        uint32_t kind=0,bytes=0;c->name[0]=0;
        rc=o->next(owner,c->path,c->cursor[c->depth]++,c->name,&kind,&bytes);
        if(rc==PNNEST_ABSENT){
            if(!c->depth){finish(&inventory,c->inventory);return 0;}
            --c->depth;c->path[c->length[c->depth]]=0;continue;
        }
        if(rc)return rc;
        if(c->name[0]=='.'&&(!c->name[1]||(c->name[1]=='.'&&!c->name[2])))continue;
        if(kind!=PNNEST_REGULAR&&kind!=PNNEST_DIRECTORY)return PNNEST_UNSUPPORTED;
        if(!pnnest_path_valid(c->name)||bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_UNSUPPORTED;
        n=length(c->name);for(uint32_t i=0;i<n;i++)if(c->name[i]=='/')return PNNEST_CORRUPT;
        uint32_t parent=c->length[c->depth];
        if(parent+1+n>=256||++c->entries>PNNEST_TREE_ENTRIES)return PNNEST_LIMIT;
        c->path[parent]='/';copy(c->path+parent+1,c->name,n+1);
        if(!pnnest_path_valid(c->path))return PNNEST_LIMIT;
        rc=o->admit(owner,c->path,kind,bytes);if(rc)return rc;
        uint8_t metadata[8];for(uint32_t i=0;i<4;i++){metadata[i]=(uint8_t)(kind>>(8*i));metadata[i+4]=(uint8_t)(bytes>>(8*i));}
        update(&inventory,(const uint8_t*)c->path,parent+n+2);update(&inventory,metadata,8);
        if(kind==PNNEST_DIRECTORY){
            if(c->depth+1>=PNNEST_TREE_DEPTH)return PNNEST_LIMIT;
            if(visit&&(rc=o->directory(owner,c->path)))return rc;
            ++c->directories;++c->depth;c->length[c->depth]=parent+1+n;c->cursor[c->depth]=0;
        }else{
            if(bytes>PNNEST_MAX_FILE_BYTES-c->bytes)return PNNEST_LIMIT;
            if(visit&&(rc=o->file(owner,c->path,bytes)))return rc;
            ++c->files;c->bytes+=bytes;c->path[parent]=0;
        }
    }
}
int pnnest_tree_prune(struct pnnest_tree*c,const struct pnnest_tree_ops*o,void*owner,const char*root){
    if(!c||!o||!o->next||!o->poll||!o->admit||!o->directory||!o->file||!root||!pnnest_path_valid(root))return PNNEST_INVALID;
    uint32_t n=length(root);for(uint32_t i=0;i<n;i++)if(root[i]=='/')return PNNEST_INVALID;
    copy(c->path,root,n+1);c->length[0]=n;c->cursor[0]=0;c->depth=0;c->entries=1;c->calls=0;
    for(;;){
        int rc=o->poll(owner);if(rc)return rc;
        if(++c->calls>512)return PNNEST_LIMIT;
        uint32_t kind=0,bytes=0;c->name[0]=0;
        rc=o->next(owner,c->path,c->cursor[c->depth],c->name,&kind,&bytes);
        if(rc==PNNEST_ABSENT){
            rc=o->poll(owner);if(rc)return rc;
            rc=o->directory(owner,c->path);if(rc)return rc;
            if(!c->depth)return 0;
            --c->depth;c->path[c->length[c->depth]]=0;continue;
        }
        if(rc)return rc;
        if(c->name[0]=='.'&&(!c->name[1]||(c->name[1]=='.'&&!c->name[2]))){++c->cursor[c->depth];continue;}
        if((kind!=PNNEST_REGULAR&&kind!=PNNEST_DIRECTORY)||!pnnest_path_valid(c->name)||bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_CONFLICT;
        n=length(c->name);for(uint32_t i=0;i<n;i++)if(c->name[i]=='/')return PNNEST_CORRUPT;
        uint32_t parent=c->length[c->depth];
        if(parent+1+n>=256||++c->entries>PNNEST_TREE_ENTRIES)return PNNEST_LIMIT;
        c->path[parent]='/';copy(c->path+parent+1,c->name,n+1);
        if(!pnnest_path_valid(c->path))return PNNEST_LIMIT;
        rc=o->admit(owner,c->path,kind,bytes);if(rc)return rc;
        if(kind==PNNEST_DIRECTORY){
            if(c->depth+1>=PNNEST_TREE_DEPTH)return PNNEST_LIMIT;
            ++c->depth;c->length[c->depth]=parent+1+n;c->cursor[c->depth]=0;
        }else{
            rc=o->poll(owner);if(rc)return rc;
            rc=o->file(owner,c->path,bytes);if(rc)return rc;c->path[parent]=0;
        }
    }
}

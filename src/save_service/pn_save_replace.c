/* SPDX-License-Identifier: MIT */
#include "pn_save_replace.h"

struct intent {
    uint32_t old_present;
    struct pnsv_fingerprint old_file, new_file;
    char target[PNSV_PATH_BYTES];
};
static const uint8_t magic[8] = {'P','N','S','A','V','E','1',0};

static void copy(void *d, const void *s, uint32_t n) {
    uint8_t *x=d; const uint8_t *y=s; while(n--) *x++=*y++;
}
static void zero(void *p, uint32_t n) { uint8_t *x=p; while(n--) *x++=0; }
static int equal(const void *a, const void *b, uint32_t n) {
    const uint8_t *x=a,*y=b; while(n--) if(*x++!=*y++) return 0; return 1;
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void put32(uint8_t *p,uint32_t v) {
    p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);p[2]=(uint8_t)(v>>16);p[3]=(uint8_t)(v>>24);
}
static uint32_t crc(const uint8_t *p,uint32_t n) {
    uint32_t v=0xffffffffu;
    while(n--) {v^=*p++;for(unsigned k=0;k<8;k++)v=(v>>1)^(0xedb88320u&(0u-(v&1u)));}
    return v^0xffffffffu;
}
static uint32_t length(const char *s) {
    if(!s)return PNSV_PATH_BYTES;
    for(uint32_t i=0;i<PNSV_PATH_BYTES;i++)if(!s[i])return i;
    return PNSV_PATH_BYTES;
}
int pnsv_reserved_name(const char *name,uint32_t bytes) {
    const char *const reserved[]={PNSV_INTENT_NAME,PNSV_TEMP_SUFFIX,PNSV_BACKUP_SUFFIX};
    const uint32_t lengths[]={sizeof(PNSV_INTENT_NAME)-1,sizeof(PNSV_TEMP_SUFFIX)-1,
                              sizeof(PNSV_BACKUP_SUFFIX)-1};
    uint32_t start=0;
    for(uint32_t i=0;i<bytes;i++)if(name[i]=='/'||name[i]=='\\')start=i+1;
    for(uint32_t k=0;k<3;k++) {
        uint32_t n=lengths[k];
        if(bytes-start<n||(!k&&bytes-start!=n))continue;
        if(equal(name+bytes-n,reserved[k],n))return 1;
    }
    return 0;
}
static int valid_io(const struct pnsv_io *io) {
    return io&&io->fingerprint&&io->read_intent&&io->create_intent&&
        io->rename&&io->remove&&io->sync;
}
static int names(const char *journal,const char *target,char *tmp,char *bak) {
    uint32_t n=length(target),j=length(journal),td=0,jd=0;
    if(!n||n+sizeof(PNSV_TEMP_SUFFIX)>PNSV_PATH_BYTES||!j||j==PNSV_PATH_BYTES)return 0;
    for(uint32_t i=0;i<n;i++)if(target[i]=='/'||target[i]=='\\')td=i+1;
    for(uint32_t i=0;i<j;i++)if(journal[i]=='/'||journal[i]=='\\')jd=i+1;
    if(td!=jd||!equal(journal,target,td))return 0;
    if((n==j&&equal(target,journal,n))||n==td)return 0;
    copy(tmp,target,n);copy(tmp+n,PNSV_TEMP_SUFFIX,sizeof(PNSV_TEMP_SUFFIX));
    copy(bak,target,n);copy(bak+n,PNSV_BACKUP_SUFFIX,sizeof(PNSV_BACKUP_SUFFIX));
    return !(j==length(tmp)&&equal(journal,tmp,j))&&!(j==length(bak)&&equal(journal,bak,j));
}
static int same(const struct pnsv_fingerprint *a,const struct pnsv_fingerprint *b) {
    return a->bytes==b->bytes&&equal(a->sha256,b->sha256,32);
}
static void encode(uint8_t *p,const struct intent *i) {
    zero(p,PNSV_INTENT_BYTES);copy(p,magic,8);put32(p+8,1);put32(p+12,i->old_present);
    put32(p+16,i->old_file.bytes);put32(p+20,i->new_file.bytes);
    copy(p+24,i->old_file.sha256,32);copy(p+56,i->new_file.sha256,32);
    copy(p+88,i->target,length(i->target));put32(p+344,crc(p,344));
}
static int decode(const uint8_t *p,struct intent *i) {
    if(!equal(p,magic,8)||get32(p+8)!=1||get32(p+12)>1||get32(p+344)!=crc(p,344))return 0;
    i->old_present=get32(p+12);i->old_file.bytes=get32(p+16);i->new_file.bytes=get32(p+20);
    copy(i->old_file.sha256,p+24,32);copy(i->new_file.sha256,p+56,32);copy(i->target,p+88,256);
    uint32_t n=length(i->target);
    if(!n||n==PNSV_PATH_BYTES||!i->new_file.bytes)return 0;
    for(uint32_t k=n;k<PNSV_PATH_BYTES;k++)if(i->target[k])return 0;
    if(!i->old_present) {
        struct pnsv_fingerprint empty;zero(&empty,sizeof(empty));
        if(!same(&i->old_file,&empty))return 0;
    }
    return 1;
}

static int complete(const struct pnsv_io *io,void *owner,const char *journal,
                    const struct intent *i) {
    char tmp[PNSV_PATH_BYTES],bak[PNSV_PATH_BYTES];
    struct pnsv_fingerprint target,temp,backup;
    int t,m,b;
    if(!names(journal,i->target,tmp,bak))return PNSV_CORRUPT;
    t=io->fingerprint(owner,i->target,&target);
    m=io->fingerprint(owner,tmp,&temp);b=io->fingerprint(owner,bak,&backup);
    if((t!=PNSV_OK&&t!=PNSV_ABSENT)||(m!=PNSV_OK&&m!=PNSV_ABSENT)||
       (b!=PNSV_OK&&b!=PNSV_ABSENT))return PNSV_IO;
    if(m==PNSV_OK&&!same(&temp,&i->new_file))return PNSV_CONFLICT;
    if(b==PNSV_OK&&(!i->old_present||!same(&backup,&i->old_file)))return PNSV_CONFLICT;
    if(t==PNSV_OK&&same(&target,&i->new_file)) {
        /* Already published (possibly same bytes as the old document). A temp
         * may remain only when old and new are identical. Every deletion is
         * constrained by the complete fingerprint checked above. */
        if(m==PNSV_OK&&(!i->old_present||!same(&i->old_file,&i->new_file)))return PNSV_CONFLICT;
        if(io->sync(owner))return PNSV_IO;
        if(m==PNSV_OK&&io->remove(owner,tmp))return PNSV_IO;
        if(b==PNSV_OK&&io->remove(owner,bak))return PNSV_IO;
        /* The target is already committed above. Order cleanup before intent
         * removal only when cleanup actually changed the namespace. */
        if((m==PNSV_OK||b==PNSV_OK)&&io->sync(owner))return PNSV_IO;
        if(io->remove(owner,journal)||io->sync(owner))return PNSV_IO;
        return PNSV_OK;
    }
    if(m!=PNSV_OK)return PNSV_CONFLICT;
    if(t==PNSV_OK) {
        if(!i->old_present||!same(&target,&i->old_file)||b!=PNSV_ABSENT)return PNSV_CONFLICT;
        if(io->rename(owner,i->target,bak)||io->sync(owner))return PNSV_IO;
    } else if((i->old_present&&b!=PNSV_OK)||(!i->old_present&&b!=PNSV_ABSENT))return PNSV_CONFLICT;
    if(io->rename(owner,tmp,i->target)||io->sync(owner))return PNSV_IO;
    /* Verify the new name before discarding the previous valid file. */
    if(io->fingerprint(owner,i->target,&target)!=PNSV_OK||!same(&target,&i->new_file))return PNSV_CONFLICT;
    /* New files have no backup to remove: publication was synchronized before
     * readback, and the final synchronization still commits intent removal. */
    if(i->old_present&&(io->remove(owner,bak)||io->sync(owner)))return PNSV_IO;
    if(io->remove(owner,journal)||io->sync(owner))return PNSV_IO;
    return PNSV_OK;
}

int pnsv_recover(const struct pnsv_io *io,void *owner,const char *journal) {
    uint8_t bytes[PNSV_INTENT_BYTES];struct intent i;int rc;
    if(!valid_io(io)||!length(journal)||length(journal)==PNSV_PATH_BYTES)return PNSV_INVALID;
    rc=io->read_intent(owner,journal,bytes,sizeof(bytes));
    if(rc==PNSV_ABSENT)return rc;
    if(rc)return rc==PNSV_CORRUPT?PNSV_CORRUPT:PNSV_IO;
    if(!decode(bytes,&i))return PNSV_CORRUPT;
    return complete(io,owner,journal,&i);
}

int pnsv_publish(const struct pnsv_io *io,void *owner,const char *journal,const char *target) {
    uint8_t bytes[PNSV_INTENT_BYTES];struct intent i;
    struct pnsv_fingerprint other;
    char tmp[PNSV_PATH_BYTES],bak[PNSV_PATH_BYTES];int rc;
    if(!valid_io(io)||!names(journal,target,tmp,bak)||
       pnsv_reserved_name(target,length(target)))return PNSV_INVALID;
    zero(&i,sizeof(i));copy(i.target,target,length(target));
    rc=io->fingerprint(owner,bak,&other);
    if(rc!=PNSV_ABSENT)return rc==PNSV_OK?PNSV_BUSY:PNSV_IO;
    rc=io->fingerprint(owner,journal,&other);
    if(rc!=PNSV_ABSENT)return rc==PNSV_OK?PNSV_BUSY:PNSV_IO;
    if(io->fingerprint(owner,tmp,&i.new_file)!=PNSV_OK||!i.new_file.bytes)return PNSV_IO;
    rc=io->fingerprint(owner,target,&i.old_file);
    if(rc!=PNSV_OK&&rc!=PNSV_ABSENT)return PNSV_IO;
    i.old_present=rc==PNSV_OK;
    if(!i.old_present)zero(&i.old_file,sizeof(i.old_file));
    encode(bytes,&i);
    rc=io->create_intent(owner,journal,bytes,sizeof(bytes));
    if(rc)return rc==PNSV_BUSY?PNSV_BUSY:PNSV_IO;
    if(io->sync(owner))return PNSV_IO;
    return complete(io,owner,journal,&i);
}

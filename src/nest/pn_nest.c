/* SPDX-License-Identifier: MIT */
#include "pn_nest.h"
#include <stddef.h>

static void zero(void *v,uint32_t n) { uint8_t *p=v;while(n--)*p++=0; }
static void copy(void *v,const void *w,uint32_t n) {
    uint8_t *p=v;const uint8_t *q=w;while(n--)*p++=*q++;
}
static int equal(const void *v,const void *w,uint32_t n) {
    const uint8_t *p=v,*q=w;while(n--)if(*p++!=*q++)return 0;return 1;
}
static int nonzero(const void *v,uint32_t n) {
    const uint8_t *p=v;while(n--)if(*p++)return 1;return 0;
}
static uint32_t length(const char *s) {
    if(!s)return PNNEST_PATH_BYTES;
    for(uint32_t n=0;n<PNNEST_PATH_BYTES;n++)if(!s[n])return n;
    return PNNEST_PATH_BYTES;
}

/* Reused bounded streaming SHA-256 from cm24_file_io.c; no allocator. */
#include "pn_nest_sha256.h"

/* Fixed endian wire format; no struct padding/pointers are persisted. */
struct intent {
    uint32_t phase,direction,bytes;
    struct pnnest_roots roots;
    struct pnnest_identity source,temp;
    struct pnnest_token tx;
    uint8_t digest[32];
    char path[PNNEST_PATH_BYTES];
};
static void put32(uint8_t *p,uint32_t n) {
    for(uint32_t i=0;i<4;i++)p[i]=(uint8_t)(n>>(i*8));
}
static uint32_t get32(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void encode(const struct intent *r,uint8_t *p) {
    struct sha s;zero(p,PNNEST_RECORD_BYTES);
    put32(p,0x3154534eu);put32(p+4,1);put32(p+8,r->phase);
    put32(p+12,r->direction);put32(p+16,r->bytes);
    copy(p+32,&r->roots,64);copy(p+96,&r->source,48);
    copy(p+144,&r->temp,48);copy(p+192,&r->tx,16);
    copy(p+208,r->digest,32);copy(p+240,r->path,256);
    start(&s);update(&s,p,512);finish(&s,p+512);
}
static int identity_valid(const struct pnnest_identity *i) {
    return nonzero(&i->object,16)&&nonzero(&i->revision,16);
}
static int decode(struct intent *r,const uint8_t *p) {
    struct sha s;uint8_t digest[32];start(&s);update(&s,p,512);finish(&s,digest);
    if(get32(p)!=0x3154534eu||get32(p+4)!=1||!equal(digest,p+512,32)||
       nonzero(p+20,12)||nonzero(p+496,16))return PNNEST_CORRUPT;
    zero(r,sizeof(*r));r->phase=get32(p+8);r->direction=get32(p+12);r->bytes=get32(p+16);
    copy(&r->roots,p+32,64);copy(&r->source,p+96,48);
    copy(&r->temp,p+144,48);copy(&r->tx,p+192,16);
    copy(r->digest,p+208,32);copy(r->path,p+240,256);
    uint32_t n=length(r->path);
    if(r->phase<1||r->phase>4||r->bytes>PNNEST_MAX_FILE_BYTES||
       !pnnest_path_valid(r->path)||nonzero(r->path+n+1,255-n)||
       !identity_valid(&r->source)||!nonzero(&r->tx,16))return PNNEST_CORRUPT;
    if(r->phase==PNNEST_COPYING) {
        if(nonzero(&r->temp,48)||nonzero(r->digest,32))return PNNEST_CORRUPT;
    } else if(!identity_valid(&r->temp)||!equal(&r->temp.owner,&r->tx,16))return PNNEST_CORRUPT;
    return 0;
}
static int same_intent(const struct intent *a,const struct intent *b) {
    return a->direction==b->direction&&a->bytes==b->bytes&&
        equal(&a->roots,&b->roots,64)&&equal(&a->source,&b->source,48)&&
        equal(&a->tx,&b->tx,16)&&equal(a->path,b->path,256)&&
        (a->phase==PNNEST_COPYING||(equal(&a->temp,&b->temp,48)&&equal(a->digest,b->digest,32)));
}
static int metadata_matches(const struct pnnest_metadata *m,const struct pnnest_identity *i,uint32_t n) {
    return m->kind==PNNEST_REGULAR&&m->bytes==n&&equal(&m->id,i,48);
}
static int sync_dst(struct pnnest_context *c,const struct pnnest_io *io,void *o) {
    int rc=io->sync_destination(o);
    if(rc==PNNEST_PENDING_DURABILITY){c->weak_barrier=1;return 0;}return rc;
}
static int save_record(struct pnnest_context *c,const struct pnnest_io *io,void *o,struct intent *r) {
    encode(r,c->record);
    int rc=io->journal_create(o,r->path,r->phase-1,c->record,sizeof(c->record));
    if(rc)return rc;
    c->phase=r->phase;return sync_dst(c,io,o);
}
static int inspect_source(const struct pnnest_io *io,void *o,const struct intent *r,struct pnnest_metadata *m) {
    int rc=io->stat(o,PNNEST_SOURCE,r->path,&r->tx,m);
    if(rc)return rc;
    return metadata_matches(m,&r->source,r->bytes)?0:PNNEST_CONFLICT;
}
static int hash_file(struct pnnest_context *c,const struct pnnest_io *io,void *o,
                     const struct intent *r,uint32_t where,const struct pnnest_identity *id,uint8_t digest[32],int copying) {
    struct sha s;uint32_t done=0,got;start(&s);
    while(done<r->bytes) {
        uint32_t n=r->bytes-done;if(n>PNNEST_BUFFER_BYTES)n=PNNEST_BUFFER_BYTES;
        int rc=io->poll(o);if(rc)return rc;
        rc=io->read_at(o,where,r->path,&r->tx,id,done,c->buffer,n,&got);
        if(rc)return rc;
        if(got!=n)return PNNEST_IO;
        update(&s,c->buffer,n);
        if(copying) {
            rc=io->poll(o);if(rc)return rc;
            rc=io->write_temp(o,&r->tx,&r->temp.object,done,c->buffer,n);if(rc)return rc;
            c->bytes_copied+=n;
        }
        done+=n;
    }
    int rc=io->read_at(o,where,r->path,&r->tx,id,done,c->buffer,1,&got);
    if(rc)return rc;
    if(got)return PNNEST_CONFLICT;
    finish(&s,digest);return 0;
}
static int valid_io(const struct pnnest_io *i) {
    return i&&i->acquire&&i->release&&i->poll&&i->stat&&i->new_tx&&
        i->journal_read&&i->journal_create&&i->journal_remove&&i->prepare_temp&&
        i->write_temp&&i->seal_temp&&i->read_at&&i->publish&&i->remove_source&&
        i->sync_destination&&i->sync_source;
}
static int run(struct pnnest_context *c,const struct pnnest_io *io,void *o,
               uint32_t direction,const char *path,const struct pnnest_roots *roots) {
    struct intent r,next;struct pnnest_metadata src,tmp,dst;
    uint32_t last=0,gap=0;uint8_t digest[32];int rc;
    zero(&r,sizeof(r));
    /* Inspect every fixed slot, including after a gap: never roll back across
     * a torn/unrecognized newer record or an absent earlier slot. */
    for(uint32_t slot=0;slot<PNNEST_RECORDS;slot++) {
        rc=io->journal_read(o,path,slot,c->record,sizeof(c->record));
        if(rc==PNNEST_ABSENT){gap=1;continue;}
        if(rc)return rc;
        if(gap||(rc=decode(&next,c->record))||next.phase!=slot+1||
           (slot&&!same_intent(&r,&next)))return PNNEST_CORRUPT;
        r=next;last=r.phase;
    }
    if(last) {
        if(r.direction!=direction||!equal(&r.roots,roots,64)||
           length(path)!=length(r.path)||!equal(path,r.path,length(path)))return PNNEST_CONFLICT;
        c->phase=last;
    } else {
        rc=io->stat(o,PNNEST_SOURCE,path,0,&src);if(rc)return rc;
        if(src.kind!=PNNEST_REGULAR||!identity_valid(&src.id))return PNNEST_UNSUPPORTED;
        if(src.bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_LIMIT;
        rc=io->stat(o,PNNEST_TARGET,path,0,&dst);
        if(rc!=PNNEST_ABSENT)return rc?rc:PNNEST_CONFLICT;
        rc=io->poll(o);if(rc)return rc;
        r.phase=PNNEST_COPYING;r.direction=direction;r.bytes=src.bytes;
        r.roots=*roots;r.source=src.id;copy(r.path,path,length(path)+1);
        rc=io->new_tx(o,&r.tx);if(rc)return rc;
        if(!nonzero(&r.tx,16))return PNNEST_CORRUPT;
        rc=save_record(c,io,o,&r);if(rc)return rc;
    }
    if(r.phase==PNNEST_COPYING) {
        rc=inspect_source(io,o,&r,&src);if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
        rc=io->stat(o,PNNEST_TARGET,path,&r.tx,&dst);
        if(rc!=PNNEST_ABSENT)return rc?rc:PNNEST_CONFLICT;
        rc=io->stat(o,PNNEST_TEMP,path,&r.tx,&tmp);
        if(rc!=0&&rc!=PNNEST_ABSENT)return rc;
        if(!rc&&(tmp.kind!=PNNEST_REGULAR||!identity_valid(&tmp.id)||!equal(&tmp.id.owner,&r.tx,16)))return PNNEST_CONFLICT;
        const struct pnnest_identity *expected=rc==PNNEST_ABSENT?0:&tmp.id;
        rc=io->poll(o);if(rc)return rc;
        rc=io->prepare_temp(o,&r.tx,expected,&tmp);if(rc)return rc;
        if(tmp.kind!=PNNEST_REGULAR||tmp.bytes||!identity_valid(&tmp.id)||!equal(&tmp.id.owner,&r.tx,16))return PNNEST_CONFLICT;
        r.temp=tmp.id;
        rc=hash_file(c,io,o,&r,PNNEST_SOURCE,&r.source,r.digest,1);if(rc)return rc;
        rc=io->seal_temp(o,&r.tx,&tmp);if(rc)return rc;
        if(tmp.kind!=PNNEST_REGULAR||tmp.bytes!=r.bytes||!identity_valid(&tmp.id)||
           !equal(&tmp.id.object,&r.temp.object,16)||!equal(&tmp.id.owner,&r.tx,16))return PNNEST_CONFLICT;
        r.temp=tmp.id;
        rc=hash_file(c,io,o,&r,PNNEST_TEMP,&r.temp,digest,0);if(rc)return rc;
        if(!equal(digest,r.digest,32))return PNNEST_CORRUPT;
        rc=inspect_source(io,o,&r,&src);if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
        r.phase=PNNEST_READY;rc=save_record(c,io,o,&r);if(rc)return rc;
    }
    /* Recovery observes the target even for READY: rename may have succeeded
     * immediately before reset or an after-effect failure. Ownership and full
     * revision identity, then bytes/digest, are all required. */
    rc=io->stat(o,PNNEST_TARGET,path,&r.tx,&dst);
    if(rc==PNNEST_ABSENT) {
        if(r.phase!=PNNEST_READY)return PNNEST_CONFLICT;
        rc=inspect_source(io,o,&r,&src);if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
        rc=io->stat(o,PNNEST_TEMP,path,&r.tx,&tmp);if(rc)return rc==PNNEST_ABSENT?PNNEST_CONFLICT:rc;
        if(!metadata_matches(&tmp,&r.temp,r.bytes))return PNNEST_CONFLICT;
        rc=hash_file(c,io,o,&r,PNNEST_TEMP,&r.temp,digest,0);if(rc)return rc;
        if(!equal(digest,r.digest,32))return PNNEST_CORRUPT;
        rc=io->poll(o);if(rc)return rc;
        rc=io->publish(o,path,&r.tx,&r.temp);if(rc)return rc;
        rc=io->stat(o,PNNEST_TARGET,path,&r.tx,&dst);if(rc)return rc;
    } else if(rc)return rc;
    if(!metadata_matches(&dst,&r.temp,r.bytes))return PNNEST_CONFLICT;
    rc=hash_file(c,io,o,&r,PNNEST_TARGET,&r.temp,digest,0);if(rc)return rc;
    if(!equal(digest,r.digest,32))return PNNEST_CORRUPT;
    /* Always obtain a fresh publication barrier during recovery. A persisted
     * PUBLISHED record alone does not prove the current lower medium. */
    rc=sync_dst(c,io,o);if(rc)return rc;
    if(r.phase==PNNEST_READY) {r.phase=PNNEST_PUBLISHED;rc=save_record(c,io,o,&r);if(rc)return rc;}
    if(c->weak_barrier)return PNNEST_PENDING_DURABILITY;
    rc=inspect_source(io,o,&r,&src);
    if(!rc) {
        if(r.phase==PNNEST_SOURCE_REMOVED)return PNNEST_CONFLICT;
        /* Establish the source medium's barrier policy BEFORE unlink too.
         * A weak source backend must never be asked to delete its source. */
        rc=io->sync_source(o);if(rc)return rc;
        rc=io->poll(o);if(rc)return rc;
        /* Destination stays protected by the same lease through this atomic
         * exact-generation unlink. No fingerprint-only deletion is possible. */
        rc=io->remove_source(o,path,&r.source);if(rc)return rc;
    } else if(rc!=PNNEST_ABSENT)return rc;
    rc=io->sync_source(o);if(rc)return rc;
    if(r.phase!=PNNEST_SOURCE_REMOVED) {
        r.phase=PNNEST_SOURCE_REMOVED;rc=save_record(c,io,o,&r);if(rc)return rc;
        if(c->weak_barrier)return PNNEST_PENDING_DURABILITY;
    }
    rc=io->journal_remove(o,path,&r.tx);if(rc)return rc;
    rc=sync_dst(c,io,o);if(rc)return rc;
    return c->weak_barrier?PNNEST_PENDING_DURABILITY:0;
}
int pnnest_transfer(struct pnnest_context *c,const struct pnnest_io *io,void *o,
                     uint32_t direction,const char *path) {
    struct pnnest_roots roots;int rc,release;
    if(!c||!valid_io(io)||!pnnest_path_valid(path)||
       (direction!=PNNEST_INBOUND&&direction!=PNNEST_OUTBOUND))return PNNEST_INVALID;
    if(c->active||c->faulted)return PNNEST_BUSY;
    c->active=1;c->phase=c->bytes_copied=c->weak_barrier=0;c->result=0;
    zero(&roots,sizeof(roots));rc=io->acquire(o,direction,&roots);
    if(!rc) {
        if(!nonzero(&roots.source_volume,16)||!nonzero(&roots.source_root,16)||
           !nonzero(&roots.target_volume,16)||!nonzero(&roots.target_root,16)||
           equal(&roots.source_volume,&roots.target_volume,16))rc=PNNEST_INVALID;
        else rc=run(c,io,o,direction,path,&roots);
        release=io->release(o);if(release)rc=release;
    }
    /* A storage error can be before or after an effect. Retain all evidence;
     * recovery requires a newly verified mount/context. No hidden cleanup. */
    if(rc==PNNEST_IO||rc==PNNEST_CORRUPT||rc==PNNEST_NO_SPACE||rc==PNNEST_NO_MEMORY)c->faulted=1;
    c->result=rc;c->active=0;return rc;
}

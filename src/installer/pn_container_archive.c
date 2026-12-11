#include "pn_container_archive.h"
static int same(const uint8_t *a,const uint8_t *b) {
    uint32_t different=0;for(unsigned i=0;i<32;i++)different|=a[i]^b[i];return !different;
}
static int32_t done(struct pna_report *r,int32_t result) {r->result=result;return result;}
int32_t pna_move(const struct pna_io *io,void *owner,const char *archive,uint32_t restore,
                 struct pna_report *r) {
    uint8_t current_hash[32],archive_hash[32],check[32];int32_t current,saved;
    if(!io||!io->inspect||!io->record||!io->rename||!archive||!archive[0]||!r||restore>1)
        return PNA_ARGUMENT;
    *r=(struct pna_report){0};
    /* Inspect both full files before even creating an intent directory. */
    current=io->inspect(owner,PNA_CURRENT,current_hash);
    saved=io->inspect(owner,archive,archive_hash);
    if(current<0||current>1||saved<0||saved>1||current==saved)return done(r,PNA_CONFLICT);
    r->current_present=(uint32_t)current;r->archive_present=(uint32_t)saved;r->measured=1;
    const uint8_t *observed=current?current_hash:archive_hash;
    for(unsigned i=0;i<32;i++)r->sha256[i]=observed[i];
    /* Only a fresh archive may CREATE a measured record. Restore and completed
     * retries require the original intact record, never a reconstructed one. */
    if(io->record(owner,r->sha256,!restore&&current)!=1||!same(r->sha256,observed))
        return done(r,PNA_RECORD);
    r->record_verified=1;
    if((!restore&&saved)||(restore&&current))return done(r,PNA_OK);
    const char *from=restore?archive:PNA_CURRENT,*to=restore?PNA_CURRENT:archive;
    if(io->inspect(owner,from,check)!=1||!same(check,r->sha256)||
       io->inspect(owner,to,check)!=0)return done(r,PNA_CONFLICT);
    r->rename_attempted=1;
    if(io->rename(owner,from,to))return done(r,PNA_RENAME);
    if(io->inspect(owner,to,check)!=1||!same(check,r->sha256)||
       io->inspect(owner,from,check)!=0)return done(r,PNA_VERIFY);
    r->current_present=restore;r->archive_present=!restore;return done(r,PNA_OK);
}

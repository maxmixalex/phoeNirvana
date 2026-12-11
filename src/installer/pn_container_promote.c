#include "pn_container_promote.h"
static int32_t done(struct pni_report *r,int32_t n) { r->result=n;return n; }
int32_t pni_promote(const struct pni_io *io,void *owner,uint32_t old,struct pni_report *r) {
    int32_t stage,target,backup;
    if(!io||!io->intent||!io->inspect||!io->rename||!r||old>1)return PNI_ARGUMENT;
    *r=(struct pni_report){0};
    /* Fresh installation owns only stage and target. An earlier independent
     * backup is outside that transaction and must remain entirely untouched.
     * Replacement mode still validates and preserves its exact predecessor. */
    stage=io->inspect(owner,PNI_STAGE);target=io->inspect(owner,PNI_TARGET);
    backup=old?io->inspect(owner,PNI_BACKUP):PNI_ABSENT;
    if(stage<0||target<0||backup<0||stage>PNI_NEW||
       (old ? backup!=PNI_ABSENT&&backup!=PNI_OLD : backup!=PNI_ABSENT))
        return done(r,PNI_CONFLICT);
    if(target==PNI_NEW) {
        if(old&&backup!=PNI_OLD)return done(r,PNI_CONFLICT);
        if(io->intent(owner)!=1)return done(r,PNI_INTENT);
        r->intent_checked=r->new_target_verified=1;r->old_backup_verified=old;
        return done(r,PNI_OK);
    }
    if(stage!=PNI_NEW || (old ? !((target==PNI_OLD&&backup==PNI_ABSENT)||
        (target==PNI_ABSENT&&backup==PNI_OLD)) : target!=PNI_ABSENT))
        return done(r,PNI_CONFLICT);
    if(io->intent(owner)!=1)return done(r,PNI_INTENT);
    r->intent_checked=1;
    if(target==PNI_OLD) {
        if(io->inspect(owner,PNI_TARGET)!=PNI_OLD||io->inspect(owner,PNI_BACKUP)!=PNI_ABSENT)
            return done(r,PNI_CONFLICT);
        r->backup_attempted=1;
        if(io->rename(owner,PNI_TARGET,PNI_BACKUP))return done(r,PNI_RENAME);
    }
    if(old&&io->inspect(owner,PNI_BACKUP)!=PNI_OLD)return done(r,PNI_VERIFY);
    r->old_backup_verified=old;
    if(io->inspect(owner,PNI_STAGE)!=PNI_NEW||io->inspect(owner,PNI_TARGET)!=PNI_ABSENT)
        return done(r,PNI_CONFLICT);
    r->promote_attempted=1;
    if(io->rename(owner,PNI_STAGE,PNI_TARGET))return done(r,PNI_RENAME);
    if(io->inspect(owner,PNI_TARGET)!=PNI_NEW||io->inspect(owner,PNI_STAGE)!=PNI_ABSENT||
       (old&&io->inspect(owner,PNI_BACKUP)!=PNI_OLD))return done(r,PNI_VERIFY);
    r->new_target_verified=1;return done(r,PNI_OK);
}

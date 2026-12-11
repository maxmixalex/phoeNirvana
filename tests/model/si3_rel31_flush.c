/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_flush.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) {fprintf(stderr,"line %u: %s\n",__LINE__,#x);exit(2);} } while(0)
static struct pnst_rel31_flush owner;
static unsigned epoch,events,fail_at,mutate_at,epoch_at,revoke_at,after,reenter,cases,flushes,lowers,stage;
static int32_t fd;
static int event(void) {
    ++events;
    if(events==mutate_at) fd=99;
    if(events==epoch_at) ++epoch;
    if(events==revoke_at) pnst_rel31_flush_revoke(&owner);
    return events==fail_at;
}
static int32_t lease(void *opaque,uint32_t value) {
    CHECK(opaque==&epoch);int bad=event();return bad || value!=epoch ? -1:0;
}
static int32_t flush_file(int32_t descriptor) {
    CHECK(descriptor==7 && stage==0);++flushes;
    if(reenter) {unsigned before=events;CHECK(pnst_rel31_flush_commit(&owner,&fd)==-1 && events==before);}
    int bad=event();if(!bad || after) stage=1;return bad?-71:0;
}
static int32_t lower_sync(void *opaque) {
    CHECK(opaque==&stage && stage==1);++lowers;
    int bad=event();if(!bad || after) stage=2;return bad?-72:0;
}
static void seed(void) {
    memset(&owner,0,sizeof(owner));epoch=1;fd=7;
    events=fail_at=mutate_at=epoch_at=revoke_at=after=reenter=flushes=lowers=stage=0;
    CHECK(pnst_rel31_flush_configure(&owner,flush_file,1,lease,&epoch,lower_sync,&stage)==PNST_OK);
    events=0;
}
static void terminal(void) {
    CHECK(pnst_rel31_flush_commit(&owner,&fd)==-1 && !owner.active && !owner.commits);
    unsigned before=events;
    CHECK(pnst_rel31_flush_commit(&owner,&fd)==-1 && events==before);++cases;
}
int main(void) {
    seed();CHECK(pnst_rel31_flush_commit(&owner,&fd)==0);
    CHECK(fd==7 && events==5 && stage==2 && owner.active && owner.phase==0 && owner.commits==1);
    CHECK(flushes==1 && lowers==1 && pnst_rel31_flush_bytes()==sizeof(owner));++cases;
    for(unsigned mode=0;mode<2;mode++) for(unsigned at=1;at<=5;at++) {
        seed();after=mode;fail_at=at;terminal();CHECK(events==at && fd==7);
    }
    for(unsigned at=1;at<=5;at++) {seed();mutate_at=at;terminal();CHECK(events==at && fd==99);}
    for(unsigned at=1;at<=5;at++) {seed();epoch_at=at;terminal();CHECK(events==at || events==at+1);}
    for(unsigned at=1;at<=5;at++) {seed();revoke_at=at;terminal();CHECK(events==at);}
    seed();reenter=1;CHECK(pnst_rel31_flush_commit(&owner,&fd)==0 && owner.commits==1 && events==5);++cases;
    seed();CHECK(pnst_rel31_flush_commit(NULL,&fd)==-1 && pnst_rel31_flush_commit(&owner,NULL)==-1);
    CHECK(pnst_rel31_flush_commit(&owner,(int32_t *)&owner.active)==-1 && events==0);
    fd=-1;CHECK(pnst_rel31_flush_commit(&owner,&fd)==-1 && events==0);++cases;
    seed();pnst_rel31_flush_revoke(&owner);
    CHECK(pnst_rel31_flush_configure(&owner,flush_file,1,lease,&epoch,lower_sync,&stage)==PNST_STATE);
    epoch=2;CHECK(pnst_rel31_flush_configure(&owner,flush_file,2,lease,&epoch,lower_sync,&stage)==PNST_OK);
    events=0;CHECK(pnst_rel31_flush_commit(&owner,&fd)==0 && fd==7);++cases;
    seed();CHECK(pnst_rel31_flush_configure(&owner,flush_file,2,lease,&epoch,lower_sync,&stage)==PNST_STATE);++cases;
    seed();pnst_rel31_flush_revoke(&owner);
    CHECK(pnst_rel31_flush_configure(&owner,NULL,2,lease,&epoch,lower_sync,&stage)==PNST_INVALID);
    CHECK(pnst_rel31_flush_configure(&owner,flush_file,2,lease,&epoch,NULL,&stage)==PNST_INVALID);++cases;
    printf("{\"status\":\"PASS\",\"cases\":%u,\"flush_bytes\":%u,\"original_rel_execution\":false}\n",cases,pnst_rel31_flush_bytes());
    return 0;
}

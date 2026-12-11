/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_cycle.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %u: %s\n",__LINE__,#x); exit(2); } } while(0)
static struct pnst_rel31_cycle c;
static unsigned events,fail_at,failed,after,stage,durable,epoch,opens,closes,cases;
static int32_t live_fd;
static int event(void) { ++events; if (events==fail_at) { failed=1; return 1; } return 0; }
static int32_t lease(void *owner,uint32_t e) { CHECK(owner==&epoch); return event() || e!=epoch ? -1:0; }
static int32_t close_file(int32_t fd) {
    CHECK(stage==0 && fd==live_fd); ++closes; int fail=event();
    if (!fail || after) { live_fd=-1; stage=1; }
    return fail ? -71:0;
}
static int32_t unmount_file(void) {
    CHECK(stage==1 && live_fd<0); int fail=event();
    if (!fail || after) stage=2;
    return fail ? -72:0;
}
static int32_t sync_lower(void *owner) {
    CHECK(owner==&durable && stage==2); int fail=event();
    if (!fail || after) { durable=1; stage=3; }
    return fail ? -73:0;
}
static int32_t mount_file(void) {
    CHECK(stage==3 && durable); int fail=event();
    if (!fail || after) stage=4;
    return fail ? -74:0;
}
static int32_t open_file(const char *path) {
    CHECK(stage==4 && !strcmp(path,"/phoenix/disk.pnst")); ++opens; int fail=event();
    if (!fail || after) { live_fd=99; stage=0; }
    return fail ? -75:live_fd;
}
static const struct pnst_rel31_lifecycle native={close_file,unmount_file,mount_file,open_file};
static void seed(void) {
    memset(&c,0,sizeof(c)); events=fail_at=failed=after=stage=durable=opens=closes=0;
    epoch=1; live_fd=7;
    CHECK(pnst_rel31_cycle_configure(&c,&native,"/phoenix/disk.pnst",1,lease,&epoch,sync_lower,&durable)==PNST_OK);
    events=0;
}
int main(void) {
    seed(); int32_t fd=live_fd;
    CHECK(pnst_rel31_cycle_commit(&c,&fd)==0);
    CHECK(events==11 && c.active && c.phase==0 && c.commits==1 && fd==99 && durable && opens==1 && closes==1);
    CHECK(pnst_rel31_cycle_bytes()==sizeof(c) && sizeof(c)<256); ++cases;
    for (unsigned mode=0;mode<2;++mode) for (unsigned at=1;at<=11;++at) {
        seed(); fd=live_fd; after=mode; fail_at=at;
        CHECK(pnst_rel31_cycle_commit(&c,&fd)==-1 && failed && !c.active && c.commits==0);
        unsigned before=events;
        CHECK(pnst_rel31_cycle_commit(&c,&fd)==-1 && events==before);
        if (at==1) CHECK(fd==7 && !closes);
        else if (at==11) CHECK(fd==99);
        else CHECK(fd==-1);
        CHECK(c.phase==(at==1?0:(at/2))); ++cases;
    }
    seed(); fd=7; c.phase=PNST_REL31_UNMOUNTING;
    CHECK(pnst_rel31_cycle_commit(&c,&fd)==-1 && events==0 && fd==7); ++cases;
    seed(); pnst_rel31_cycle_revoke(&c);
    CHECK(pnst_rel31_cycle_configure(&c,&native,c.path,1,lease,&epoch,sync_lower,&durable)==PNST_STATE);
    epoch=2;
    CHECK(pnst_rel31_cycle_configure(&c,&native,c.path,2,lease,&epoch,sync_lower,&durable)==PNST_OK);
    fd=7; CHECK(pnst_rel31_cycle_commit(&c,&fd)==0 && fd==99); ++cases;
    seed(); ++epoch; fd=7;
    CHECK(pnst_rel31_cycle_commit(&c,&fd)==-1 && fd==7 && !closes); ++cases;
    seed(); pnst_rel31_cycle_revoke(&c);
    CHECK(pnst_rel31_cycle_configure(&c,&native,"",2,lease,&epoch,sync_lower,&durable)==PNST_INVALID);
    CHECK(pnst_rel31_cycle_configure(&c,&native,"path",2,lease,&epoch,NULL,&durable)==PNST_INVALID); ++cases;
    printf("{\"status\":\"PASS\",\"cases\":%u,\"cycle_bytes\":%u,\"original_rel_filesystem_execution\":false}\n",cases,pnst_rel31_cycle_bytes());
    return 0;
}

/* SPDX-License-Identifier: MIT
 * Actual adapter and transaction C with a simulated original seek/read/write
 * ABI. This is NOT execution of the original REL filesystem. */
#include "pnst_rel31_io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NSECT 8u
#define FILE_BYTES (PNST_DATA_OFFSET + NSECT * PNST_SECTOR_BYTES)
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %u: %s\n",__LINE__,#x); exit(2); } } while (0)
struct media {
    unsigned char cache[FILE_BYTES], durable[FILE_BYTES];
    uint32_t size, pos, events, fail_at, failed, after, commits, epoch;
    uint32_t swap_header, shrink, revoke, calls;
    int32_t fd;
};
static struct media m, seed_media;
static struct pnst_context ctx;
static struct pnst_rel31_owner owner;
static struct pnst_rel31_binding binding;
static unsigned char uuid[16] = {0x51,0x33,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
static unsigned char old_data[8192], new_data[8192], output[8192];
static unsigned cases;
static int event(void) {
    ++m.events;
    if (m.events != m.fail_at) return 0;
    m.failed = 1; return 1;
}
static int32_t plain_read(void *unused, uint32_t off, void *p, uint32_t bytes) {
    (void)unused; CHECK(off <= m.size && bytes <= m.size - off);
    memcpy(p,m.cache+off,bytes); return 0;
}
static int32_t plain_write(void *unused, uint32_t off, const void *p, uint32_t bytes) {
    (void)unused; CHECK(off <= m.size && bytes <= m.size - off);
    memcpy(m.cache+off,p,bytes); return 0;
}
static int32_t plain_sync(void *unused) {
    (void)unused; memcpy(m.durable,m.cache,m.size); return 0;
}
static int32_t plain_size(void *unused, uint32_t *size) { (void)unused; *size=m.size; return 0; }
static int32_t plain_resize(void *unused, uint32_t size) {
    (void)unused; if (size > FILE_BYTES) return -1; m.size=size; return 0;
}
static const struct pnst_io plain = {plain_read,plain_write,plain_sync,plain_size,plain_resize};
static int32_t native_seek(int32_t fd, int32_t offset, uint32_t whence) {
    ++m.calls; CHECK(fd == m.fd && offset >= 0 && (whence == 0 || whence == 2));
    if (event()) return -1;
    if (whence == 2) { CHECK(!offset); m.pos=m.size; }
    else { CHECK((uint32_t)offset <= m.size); m.pos=(uint32_t)offset; }
    return (int32_t)m.pos;
}
static int32_t native_read(int32_t fd, void *data, uint32_t bytes) {
    ++m.calls; CHECK(fd == m.fd && bytes && bytes <= 8192 && m.pos+bytes <= m.size);
    int fail=event(); uint32_t n=fail ? (m.after ? bytes : bytes/2) : bytes;
    memcpy(data,m.cache+m.pos,n); m.pos+=n;
    return fail ? (int32_t)bytes-1 : (int32_t)bytes;
}
static int32_t native_write(int32_t fd, const void *data, uint32_t bytes) {
    ++m.calls; CHECK(fd == m.fd && bytes && bytes <= 8192 && m.pos+bytes <= m.size);
    int fail=event(); uint32_t n=fail ? (m.after ? bytes : bytes/2) : bytes;
    memcpy(m.cache+m.pos,data,n); m.pos+=n;
    return fail ? (int32_t)bytes-1 : (int32_t)bytes;
}
static const struct pnst_rel31_native native={native_seek,native_read,native_write};
static int32_t lease(void *opaque, uint32_t epoch) {
    CHECK(opaque == &m);
    return event() || epoch != m.epoch ? -1 : 0;
}
static int32_t commit(void *opaque, int32_t *fd) {
    CHECK(opaque == &m && *fd == m.fd); ++m.commits;
    int fail=event();
    if (!fail || m.after) memcpy(m.durable,m.cache,m.size);
    ++m.fd; *fd=m.fd; /* The callback may replace the handle, including on failure. */
    if (m.swap_header) m.cache[m.swap_header] ^= 1;
    if (m.shrink) m.size-=2048;
    if (m.revoke) ++m.epoch;
    return fail ? -1 : 0;
}
static void reset_events(void) { m.events=0; m.fail_at=0; m.failed=0; m.calls=0; }
static void attach(struct pnst_rel31_binding *b, uint32_t epoch) {
    m.epoch=epoch;
    CHECK(pnst_rel31_configure(&owner,&native,m.fd,epoch,lease,&m,commit,&m,
                               PNST_REL31_CLOSE_REBUILD_AND_LOWER) == PNST_OK);
    CHECK(pnst_rel31_bind(b,&owner,epoch) == PNST_OK);
    CHECK(pnst_rel31_open_context(&ctx,b,uuid,NSECT) == PNST_OK);
    reset_events();
}
static void seed(void) {
    memset(&m,0,sizeof(m)); memset(&owner,0,sizeof(owner)); memset(&binding,0,sizeof(binding));
    m.fd=11; m.epoch=1;
    for (unsigned i=0;i<8192;++i) { old_data[i]=(unsigned char)(3+i*29); new_data[i]=(unsigned char)(71+i*43); }
    CHECK(pnst_format(&ctx,&plain,NULL,uuid,NSECT) == PNST_OK);
    CHECK(pnst_write(&ctx,10,0,old_data,4) == PNST_OK);
    seed_media=m; attach(&binding,1);
}
static void header(void) {
    struct pnst_identity identity, before;
    unsigned char copy[2048], wrong[16];
    seed(); memcpy(copy,m.cache,2048);
    CHECK(pnst_validate_header(copy,2048,m.size,uuid,NSECT,&identity) == PNST_OK);
    CHECK(!memcmp(copy,m.cache,2048) && !memcmp(identity.uuid,uuid,16));
    CHECK(identity.sectors == NSECT && identity.file_bytes == FILE_BYTES);
    for (unsigned at=0;at<2048;++at) {
        copy[at]^=1; memset(&identity,0xa5,sizeof(identity)); before=identity;
        CHECK(pnst_validate_header(copy,2048,m.size,NULL,0,&identity) == PNST_CORRUPT);
        CHECK(!memcmp(&identity,&before,sizeof(identity))); copy[at]^=1; ++cases;
    }
    memcpy(wrong,uuid,16); wrong[0]^=1;
    CHECK(pnst_validate_header(copy,2048,m.size,wrong,0,&identity) == PNST_IDENTITY);
    CHECK(pnst_validate_header(copy,2048,m.size,NULL,NSECT+1,&identity) == PNST_IDENTITY);
    CHECK(pnst_validate_header(copy,2048,m.size-1,NULL,0,&identity) == PNST_CAPACITY);
    CHECK(pnst_validate_header(copy,2048,0xffffffffu,NULL,0,&identity) == PNST_CAPACITY);
    CHECK(pnst_validate_header(copy,2047,m.size,NULL,0,&identity) == PNST_INVALID);
    CHECK(pnst_validate_header(NULL,2048,m.size,NULL,0,&identity) == PNST_INVALID);
    CHECK(pnst_validate_header(copy,2048,m.size,NULL,0,NULL) == PNST_INVALID);
    CHECK(pnst_validate_header(copy,2048,m.size,NULL,0,(struct pnst_identity *)(void *)copy) == PNST_INVALID);
    CHECK(!memcmp(copy,m.cache,2048));
    ++cases;
}
static void healthy(void) {
    seed(); CHECK(pnst_rel31_io()->resize == NULL && owner.header_bound);
    CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_OK);
    CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_ALREADY_COMMITTED);
    CHECK(pnst_read(&ctx,4,output,4) == PNST_OK && !memcmp(output,new_data,8192));
    CHECK(!memcmp(m.durable+PNST_DATA_OFFSET+8192,new_data,8192));
    CHECK(owner.fd == m.fd && owner.syncs == 4 && owner.active);
    CHECK(pnst_rel31_owner_bytes() == sizeof(owner) && sizeof(owner) < 256);
    CHECK(pnst_sync(&ctx) == PNST_OK && pnst_close(&ctx) == PNST_OK);
    ++cases;
}
static void faults(void) {
    seed(); CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_OK);
    unsigned events=m.events;
    for (unsigned after=0;after<2;++after) for (unsigned at=1;at<=events;++at) {
        seed(); m.fail_at=at; m.after=after;
        CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_IO);
        CHECK(m.failed && !owner.active && ctx.state == PNST_FAULT);
        unsigned stopped=m.events;
        CHECK(pnst_sync(&ctx) == PNST_STATE && m.events == stopped);
        memcpy(m.cache,m.durable,FILE_BYTES); reset_events();
        struct pnst_rel31_binding fresh={0}; attach(&fresh,2);
        CHECK(ctx.last_txid == 10 || ctx.last_txid == 20);
        CHECK(pnst_read(&ctx,0,output,4) == PNST_OK && !memcmp(output,old_data,8192));
        CHECK(pnst_read(&ctx,4,output,4) == PNST_OK);
        if (ctx.last_txid == 20) CHECK(!memcmp(output,new_data,8192));
        else for (unsigned i=0;i<8192;++i) CHECK(!output[i]);
        int32_t expected=ctx.last_txid == 20 ? PNST_ALREADY_COMMITTED : PNST_OK;
        CHECK(pnst_write(&ctx,20,4,new_data,4) == expected);
        ++cases;
    }
}
static void opening_faults(void) {
    seed(); pnst_rel31_revoke(&owner);
    struct pnst_rel31_binding fresh={0}; m.epoch=2;
    CHECK(pnst_rel31_configure(&owner,&native,m.fd,2,lease,&m,commit,&m,2) == PNST_OK);
    CHECK(pnst_rel31_bind(&fresh,&owner,2) == PNST_OK); reset_events();
    CHECK(pnst_rel31_open_context(&ctx,&fresh,uuid,NSECT) == PNST_OK);
    unsigned events=m.events;
    for (unsigned after=0;after<2;++after) for (unsigned at=1;at<=events;++at) {
        m=seed_media; memset(&owner,0,sizeof(owner)); memset(&binding,0,sizeof(binding));
        CHECK(pnst_rel31_configure(&owner,&native,m.fd,1,lease,&m,commit,&m,2) == PNST_OK);
        CHECK(pnst_rel31_bind(&binding,&owner,1) == PNST_OK); reset_events();
        m.fail_at=at; m.after=after;
        CHECK(pnst_rel31_open_context(&ctx,&binding,uuid,NSECT) == PNST_IO);
        CHECK(m.failed && !owner.active && ctx.state == PNST_FAULT);
        memcpy(m.cache,m.durable,FILE_BYTES); reset_events();
        struct pnst_rel31_binding retry={0}; attach(&retry,2);
        CHECK(ctx.last_txid == 10);
        CHECK(pnst_read(&ctx,0,output,4) == PNST_OK && !memcmp(output,old_data,8192));
        ++cases;
    }
}
static void identity_and_lease(void) {
    for (unsigned change=0;change<4;++change) {
        seed();
        if (change == 0) m.swap_header=32;
        if (change == 1) m.swap_header=1200; /* Full header CRC, not only prefix. */
        if (change == 2) m.shrink=1;
        if (change == 3) m.revoke=1;
        CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_IO);
        CHECK(!owner.active && ctx.state == PNST_FAULT); ++cases;
    }
    seed(); pnst_rel31_revoke(&owner);
    CHECK(pnst_rel31_configure(&owner,&native,m.fd,1,lease,&m,commit,&m,2) == PNST_STATE);
    struct pnst_rel31_binding fresh={0}; attach(&fresh,2);
    unsigned before=m.events;
    CHECK(pnst_rel31_io()->sync(&binding) == -1);
    CHECK(pnst_rel31_open_context(&ctx,&binding,uuid,NSECT) == PNST_STATE);
    CHECK(owner.active && m.events == before && ctx.state == PNST_READY);
    CHECK(pnst_write(&ctx,20,4,new_data,4) == PNST_OK); ++cases;
    /* Invalid or unexpected initial identity cannot trigger replay or commit. */
    for (unsigned bad=0;bad<3;++bad) {
        m=seed_media; memset(&owner,0,sizeof(owner)); memset(&binding,0,sizeof(binding));
        CHECK(pnst_rel31_configure(&owner,&native,m.fd,1,lease,&m,commit,&m,2) == PNST_OK);
        CHECK(pnst_rel31_bind(&binding,&owner,1) == PNST_OK);
        unsigned char expected[16]; memcpy(expected,uuid,16);
        if (bad == 0) m.cache[1200]^=1;
        if (bad == 1) expected[0]^=1;
        if (bad == 2) m.size-=2048;
        CHECK(pnst_rel31_open_context(&ctx,&binding,expected,NSECT) < 0);
        CHECK(!owner.active && !owner.header_bound && !m.commits); ++cases;
    }
}
static void bounds(void) {
    const struct pnst_io *api=pnst_rel31_io();
    for (unsigned which=0;which<7;++which) {
        seed(); unsigned calls=m.calls;
        int32_t result;
        if (which == 0) result=api->write_at(&binding,0,output,2048);
        else if (which == 1) result=api->read_at(&binding,0,output,8193);
        else if (which == 2) result=api->read_at(&binding,FILE_BYTES-1,output,2);
        else if (which == 3) result=api->read_at(&binding,0,&owner,64);
        else if (which == 4) result=api->read_at(&binding,0,&binding,8);
        else if (which == 5) result=api->read_at(&binding,0,NULL,2048);
        else result=api->size(&binding,&owner.epoch);
        CHECK(result && !owner.active && m.calls == calls); ++cases;
    }
    seed(); owner.busy=1; unsigned before=m.events;
    CHECK(api->read_at(&binding,0,output,2048) == -1 && m.events == before && owner.active);
    owner.busy=0; CHECK(pnst_read(&ctx,0,output,4) == PNST_OK); ++cases;
}
int main(int argc,char **argv) {
    CHECK(argc == 2);
    if (!strcmp(argv[1],"header")) header();
    else if (!strcmp(argv[1],"healthy")) healthy();
    else if (!strcmp(argv[1],"faults")) faults();
    else if (!strcmp(argv[1],"identity")) identity_and_lease();
    else if (!strcmp(argv[1],"opening")) opening_faults();
    else if (!strcmp(argv[1],"bounds")) bounds();
    else CHECK(0);
    printf("{\"suite\":\"%s\",\"status\":\"PASS\",\"cases\":%u,\"context_bytes\":%u,\"owner_bytes\":%u,\"physical_execution\":false}\n",
           argv[1],cases,pnst_context_bytes(),pnst_rel31_owner_bytes());
    return 0;
}

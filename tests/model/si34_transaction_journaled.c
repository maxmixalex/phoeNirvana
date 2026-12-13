/* Exercise actual format3 code with the existing torn/early-durable backend.
 * Artificial byte crashes are component tests, not electrical power tests. */
#define main original_transaction_fixture_entry
#include "si3_transaction.c"
#undef main

static struct media pending_base, interrupted;
static unsigned char expected_a[LOGICAL_BYTES], expected_ab[LOGICAL_BYTES];
static unsigned barriers;
static int32_t counted_barrier(void *o) { ++barriers; return barrier(o); }
static const struct pnst_io counted_api={rd,wr,counted_barrier,size_of,resize_file};

static void verify_logical(const unsigned char *wanted) {
    for (unsigned lba=0;lba<NSECT;lba+=4) {
        CHECK(pnst_read(&ctx,lba,readback,4)==PNST_OK);
        CHECK(!memcmp(readback,wanted+lba*PNST_SECTOR_BYTES,8192));
    }
}
static void setup(void) {
    blank(&m); pattern(a,7); pattern(b,29); pattern(payload,81);
    CHECK(pnst_format_strict(&ctx,&counted_api,&m,uuid,NSECT)==PNST_OK);
    memset(expected_a,0,sizeof(expected_a));
    memcpy(expected_a+PNST_SECTOR_BYTES,a,4096);
    memcpy(expected_ab,expected_a,sizeof(expected_a));
    memcpy(expected_ab+2*PNST_SECTOR_BYTES,b,8192);
    reset_events(&m); barriers=0;
    CHECK(pnst_write_journaled(&ctx,10,1,a,2)==PNST_OK);
    CHECK(barriers==2 && ctx.pending_home==1);
    /* The acknowledgement is recoverable although home still has old bytes. */
    CHECK(memcmp(m.durable+PNST_DATA_OFFSET+PNST_SECTOR_BYTES,a,4096));
    pending_base=m;
}
static void restore_pending(unsigned through) {
    setup(); m.through=through; reset_events(&m); barriers=0;
}
static void recover_expected(void) {
    crash(&m);
    int32_t rc=pnst_open_strict(&ctx,&counted_api,&m,uuid,NSECT);
    if (rc==PNST_CORRUPT) { ++cases; return; }
    CHECK(rc==PNST_OK && (ctx.last_txid==10 || ctx.last_txid==20));
    verify_logical(ctx.last_txid==20?expected_ab:expected_a);
    ++cases;
}
static void journaled_happy(void) {
    setup(); verify_logical(expected_a); CHECK(barriers==2);
    CHECK(pnst_write_journaled(&ctx,10,1,a,2)==PNST_ALREADY_COMMITTED);
    CHECK(ctx.pending_home && barriers==2);
    CHECK(pnst_write_journaled(&ctx,20,2,b,4)==PNST_OK && barriers==4);
    verify_logical(expected_ab); CHECK(ctx.pending_home);
    CHECK(!memcmp(m.durable+PNST_DATA_OFFSET+PNST_SECTOR_BYTES,a,4096));
    interrupted=m; recover_expected(); CHECK(ctx.last_txid==20);
    m=interrupted; crash(&m);
    CHECK(pnst_open_strict(&ctx,&counted_api,&m,uuid,NSECT)==PNST_OK);
    verify_logical(expected_ab);
    setup(); CHECK(pnst_write_journaled(&ctx,20,2,b,4)==PNST_OK);
    CHECK(pnst_sync(&ctx)==PNST_OK && barriers==5 && !ctx.pending_home);
    CHECK(!memcmp(m.durable+PNST_DATA_OFFSET,expected_ab,LOGICAL_BYTES));
    CHECK(pnst_close(&ctx)==PNST_OK && ctx.state==PNST_CLOSED); ++cases;
    setup(); struct media before=m;
    CHECK(pnst_write(&ctx,10,1,b,2)==PNST_CONFLICT);
    CHECK(!memcmp(&m,&before,sizeof(m)) && ctx.pending_home);
    CHECK(pnst_write(&ctx,10,1,a,2)==PNST_ALREADY_COMMITTED);
    CHECK(!ctx.pending_home && !memcmp(m.durable+PNST_DATA_OFFSET,expected_a,LOGICAL_BYTES)); ++cases;
}
static void write_faults(void) {
    setup(); reset_events(&m);
    CHECK(pnst_write_journaled(&ctx,20,2,b,4)==PNST_OK); unsigned n=m.event;
    for (unsigned early=0;early<2;++early) for(unsigned mode=BEFORE;mode<=SCATTER;++mode)
    for(unsigned at=1;at<=n;++at) {
        restore_pending(early); m.fail_at=at; m.mode=mode;
        CHECK(pnst_write_journaled(&ctx,20,2,b,4)<0 && m.failed && ctx.state==PNST_FAULT);
        unsigned stopped=m.event;
        CHECK(pnst_read(&ctx,1,readback,2)==PNST_STATE && pnst_sync(&ctx)==PNST_STATE && m.event==stopped);
        recover_expected();
    }
}
static void sync_faults(void) {
    setup(); reset_events(&m); CHECK(pnst_sync(&ctx)==PNST_OK); unsigned n=m.event;
    for(unsigned early=0;early<2;++early) for(unsigned mode=BEFORE;mode<=SCATTER;++mode)
    for(unsigned at=1;at<=n;++at) {
        restore_pending(early); m.fail_at=at; m.mode=mode;
        CHECK(pnst_sync(&ctx)<0 && m.failed && ctx.state==PNST_FAULT);
        recover_expected(); CHECK(ctx.last_txid==10);
    }
}
static void repeated_recovery(void) {
    setup(); CHECK(pnst_write_journaled(&ctx,20,2,b,4)==PNST_OK); interrupted=m;
    crash(&m); CHECK(pnst_open_strict(&ctx,&counted_api,&m,uuid,NSECT)==PNST_OK); unsigned n=m.event;
    for(unsigned early=0;early<2;++early) for(unsigned mode=BEFORE;mode<=SCATTER;++mode)
    for(unsigned at=1;at<=n;++at) {
        m=interrupted; crash(&m); m.through=early; m.fail_at=at; m.mode=mode;
        CHECK(pnst_open_strict(&ctx,&counted_api,&m,uuid,NSECT)<0 && m.failed);
        recover_expected(); CHECK(ctx.last_txid==20);
    }
}
static void corrupt_payload(void) {
    setup(); unsigned off=PNST_SECTOR_BYTES+ctx.slot*PNST_SLOT_BYTES+PNST_SECTOR_BYTES;
    m.cache[off+17]^=1; m.durable[off+17]^=1;
    struct media before=m;
    CHECK(pnst_read(&ctx,0,readback,4)==PNST_CORRUPT);
    CHECK(!memcmp(m.cache,before.cache,FILE_BYTES)); ++cases;
    setup(); off=PNST_SECTOR_BYTES+ctx.slot*PNST_SLOT_BYTES+PNST_SECTOR_BYTES;
    m.cache[off+17]^=1; m.durable[off+17]^=1; before=m;
    CHECK(pnst_write_journaled(&ctx,20,2,b,4)==PNST_CORRUPT);
    CHECK(!memcmp(m.cache,before.cache,FILE_BYTES)); ++cases;
}
int main(void) {
    cases=0; journaled_happy(); write_faults(); sync_faults(); repeated_recovery(); corrupt_payload();
    printf("{\"status\":\"PASS\",\"cases\":%u,\"continuous_two_writes_plus_sync_barriers\":5,\"legacy_two_writes_plus_sync_barriers\":7,\"context_bytes\":%u,\"physical_execution\":false}\n",cases,pnst_context_bytes());
    return 0;
}

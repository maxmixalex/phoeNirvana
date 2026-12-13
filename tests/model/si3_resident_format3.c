/* Reuse the byte/ABI fixture; its renamed test entry is not run here. All
 * transactions and lifecycle sequencing execute the actual production C. */
#define main shared_adapter_test_entry
#include "si3_rel31_adapter.c"
#undef main
#include "resident_format3.h"

static struct pnr3_service service;
static _Alignas(4) unsigned char payload3[8192];
static unsigned mounted3,opened3;
static unsigned writes3,reads3,syncs3;
static int32_t read3(int32_t fd,void *data,uint32_t bytes) {
    ++reads3; return native_read(fd,data,bytes);
}
static int32_t write3(int32_t fd,const void *data,uint32_t bytes) {
    ++writes3; return native_write(fd,data,bytes);
}
static const struct pnst_rel31_native native3={native_seek,read3,write3};
static int32_t close3(int32_t fd) {
    CHECK(opened3 && fd==m.fd); int fail=event();
    opened3=0; return fail?-11:0;
}
static int32_t unmount3(void) {
    CHECK(mounted3 && !opened3); int fail=event(); mounted3=0; return fail?-12:0;
}
static int32_t mount3(void) {
    CHECK(!mounted3 && !opened3); int fail=event(); mounted3=1; return fail?-13:0;
}
static int32_t open3(const char *path) {
    CHECK(mounted3 && !opened3 && !strcmp(path,"A:\\phoe-os.pnsc"));
    if(event()) return -14;
    opened3=1; return ++m.fd;
}
static int32_t lower3(void *owner3) {
    CHECK(owner3==&m && !mounted3 && !opened3); int fail=event();
    ++syncs3;
    if(!fail || m.after) memcpy(m.durable,m.cache,m.size);
    return fail?-15:0;
}
static const struct pnst_rel31_lifecycle lifecycle3={close3,unmount3,mount3,open3};
static struct pnr3_config config3(void) {
    struct pnr3_config cfg;
    memcpy(cfg.uuid,uuid,16); cfg.sectors=NSECT; cfg.epoch=m.epoch;
    cfg.payload=(uintptr_t)payload3; cfg.path="A:\\phoe-os.pnsc"; return cfg;
}
static void open_service(void) {
    memset(&service,0,sizeof(service)); mounted3=1; opened3=0;
    struct pnr3_config cfg=config3();
    CHECK(pnr3_test_init(&service,&cfg,lease,&m,lower3,&m,&native3,&lifecycle3)==PNSC_OK);
    CHECK(service.transaction.last_txid==10 || service.transaction.last_txid==11);
    reset_events(); writes3=reads3=syncs3=0;
}
static void seed3(void) { seed(); reset_events(); open_service(); }
int main(void) {
    cases=0; seed3();
    CHECK(service.transaction.last_txid==10);
    memcpy(payload3,new_data,8192);
    CHECK(pnr3_write(&service,4,payload3,4)==PNSC_OK);
    CHECK(service.transaction.last_txid==11 && service.transaction.generation==2);
    CHECK(pnr3_sync(&service)==PNSC_OK && pnr3_close(&service)==PNSC_OK);
    CHECK(!mounted3 && !opened3 && service.state==PNR3_CLOSED);
    CHECK(pnr3_sync(&service)==PNSC_STATE);
    memcpy(m.cache,m.durable,FILE_BYTES); reset_events(); open_service();
    CHECK(service.transaction.last_txid==11);
    CHECK(pnr3_read(&service,4,payload3,4)==PNSC_OK && !memcmp(payload3,new_data,8192));
    unsigned unchanged_generation=service.transaction.generation;
    writes3=syncs3=0;
    CHECK(pnr3_write(&service,4,payload3,4)==PNSC_OK && service.transaction.last_txid==11);
    CHECK(service.transaction.generation==unchanged_generation && !writes3 && syncs3==1);
    CHECK(!memcmp(m.cache,m.durable,FILE_BYTES)); ++cases;
    seed3(); memcpy(payload3,new_data,8192);
    CHECK(pnr3_write(&service,4,payload3,4)==PNSC_OK); unsigned event_count=m.events;
    for(unsigned effect=0;effect<2;++effect) for(unsigned at=1;at<=event_count;++at) {
        seed3(); memcpy(payload3,new_data,8192); m.fail_at=at; m.after=effect;
        CHECK(pnr3_write(&service,4,payload3,4)<0 && m.failed && service.state==PNR3_FAULT);
        unsigned stopped=m.events;
        CHECK(pnr3_sync(&service)==PNSC_STATE && pnr3_close(&service)==PNSC_STATE && m.events==stopped);
        memcpy(m.cache,m.durable,FILE_BYTES); reset_events(); open_service();
        uint64_t previous=service.transaction.last_txid;
        CHECK(pnr3_read(&service,4,payload3,4)==PNSC_OK);
        if(previous==11) CHECK(!memcmp(payload3,new_data,8192));
        else for(unsigned j=0;j<8192;++j) CHECK(!payload3[j]);
        memcpy(payload3,new_data,8192); CHECK(pnr3_write(&service,4,payload3,4)==PNSC_OK);
        CHECK(service.transaction.last_txid==(previous==11?previous:previous+1)); ++cases;
    }
    /* Every failed comparison/lease/sync callback must fail closed, even
     * though the requested bytes were already durable before this call. */
    seed3(); memcpy(payload3,old_data,8192);
    CHECK(pnr3_write(&service,0,payload3,4)==PNSC_OK);
    unsigned unchanged_events=m.events;
    CHECK(!writes3 && syncs3==1 && service.transaction.last_txid==10);
    CHECK(!memcmp(m.durable,seed_media.durable,FILE_BYTES));
    for(unsigned effect=0;effect<2;++effect) for(unsigned at=1;at<=unchanged_events;++at) {
        seed3(); memcpy(payload3,old_data,8192); m.fail_at=at; m.after=effect;
        CHECK(pnr3_write(&service,0,payload3,4)<0 && m.failed && service.state==PNR3_FAULT);
        CHECK(!writes3 && !memcmp(m.durable,seed_media.durable,FILE_BYTES));
        unsigned stopped=m.events;
        CHECK(pnr3_sync(&service)==PNSC_STATE && m.events==stopped);
        memcpy(m.cache,m.durable,FILE_BYTES); reset_events(); open_service();
        CHECK(service.transaction.last_txid==10);
        CHECK(pnr3_read(&service,0,payload3,4)==PNSC_OK && !memcmp(payload3,old_data,8192));
        ++cases;
    }
    /* One differing final byte must still publish a complete new transaction. */
    seed3(); memcpy(payload3,old_data,8192); payload3[8191]^=1;
    CHECK(pnr3_write(&service,0,payload3,4)==PNSC_OK);
    CHECK(writes3 && syncs3==3 && service.transaction.last_txid==11);
    CHECK(!memcmp(m.durable+PNST_DATA_OFFSET,payload3,8192)); ++cases;
    seed3(); unsigned before=m.events;
    CHECK(pnr3_read(&service,0,payload3+4,1)==PNSC_INVALID);
    CHECK(pnr3_write(&service,0,payload3,5)==PNSC_INVALID);
    CHECK(pnr3_read(&service,NSECT,payload3,1)==PNSC_INVALID && m.events==before);
    struct pnr3_config cfg=config3();
    CHECK(pnr3_test_init(&service,&cfg,lease,&m,lower3,&m,&native,&lifecycle3)==PNSC_STATE); ++cases;
    seed3(); ++m.epoch;
    CHECK(pnr3_sync(&service)==PNSC_EPOCH && service.state==PNR3_FAULT); ++cases;
    seed3(); service.transaction.last_txid=UINT64_MAX;
    CHECK(pnr3_write(&service,0,payload3,1)==PNSC_STATE && !m.calls); ++cases;
    seed3(); service.transaction.sectors++;
    CHECK(pnr3_read(&service,0,payload3,1)==PNSC_IDENTITY && !m.calls); ++cases;
    CHECK(pnr3_result(PNST_CORRUPT)==PNSC_IO && pnr3_result(PNST_CAPACITY)==PNSC_IDENTITY);
    CHECK(pnr3_service_bytes()==sizeof(service) && sizeof(service)<4096);
    printf("{\"status\":\"PASS\",\"cases\":%u,\"write_callback_events\":%u,\"service_bytes\":%u,\"original_rel_filesystem_execution\":false}\n",
           cases,event_count,pnr3_service_bytes());
    return 0;
}

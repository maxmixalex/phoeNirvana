/* SPDX-License-Identifier: MIT
 * Run the production preflight with byte-position faults, independent of its
 * chosen read chunk. This is a host I/O boundary fixture, not a model/device. */
#define main preflight_baseline_main
#include "test_si34_launcher_preflight.c"
#undef main

static void stream_case(const char *name,int32_t expected) {
    struct pnl_observation o;
    int32_t result=pnl_check_existing(&io,0,scratch,sizeof(scratch),identity,&o);
    assert(result==expected&&o.result==expected);
    assert(file.opens==1&&file.closes==(file.fail_open?0u:1u));
    assert(o.read_calls==file.reads&&o.bytes_read<=PNL_CONTAINER_BYTES);
    assert(file.position>=o.bytes_read&&file.position-o.bytes_read<=1u);
    assert(o.close_attempted==!file.fail_open);
    assert(o.close_succeeded==(!file.fail_open&&!file.close_error));
    if(expected==PNL_OK) {
        assert(o.header_valid&&o.exact_length&&o.close_succeeded);
        assert(o.bytes_read==PNL_CONTAINER_BYTES&&file.position==PNL_CONTAINER_BYTES);
        assert(file.error_queries==2);
    }
    scratch_unchanged_outside();
    printf("OBS {\"case\":\"%s\",\"sectors\":%u,\"container_bytes\":%u,"
           "\"result\":%d,\"bytes_read\":%u,\"read_calls\":%u,\"max_read\":%u,"
           "\"header_valid\":%u,\"exact_length\":%u,\"close_succeeded\":%u}\n",
           name,PNL_CONTAINER_SECTORS,PNL_CONTAINER_BYTES,result,o.bytes_read,
           file.reads,file.max_read,o.header_valid,o.exact_length,o.close_succeeded);
}

int main(void) {
    assert(preflight_baseline_main()==0);
    reset();stream_case("complete-file",PNL_OK);
    /* Header, old/new chunk boundaries, interior bytes, final byte and EOF. */
    static const uint32_t cuts[]={0u,1u,2047u,2048u,2049u,4095u,4096u,
        6143u,6144u,8192u,PNL_CONTAINER_BYTES-4097u,
        PNL_CONTAINER_BYTES-4096u,PNL_CONTAINER_BYTES-1u};
    for(unsigned i=0;i<sizeof(cuts)/sizeof(cuts[0]);i++) {
        char name[48];
        reset();file.short_at=cuts[i];
        snprintf(name,sizeof(name),"short-at-%u",cuts[i]);stream_case(name,PNL_READ);
        reset();file.bytes=cuts[i];
        snprintf(name,sizeof(name),"truncated-at-%u",cuts[i]);stream_case(name,PNL_READ);
    }
    reset();file.bytes=PNL_CONTAINER_BYTES+1u;stream_case("appended-byte",PNL_TRAILING);
    reset();file.bytes=PNL_CONTAINER_BYTES+4096u;stream_case("appended-block",PNL_TRAILING);
    reset();file.error_at=2048u;stream_case("header-ferror",PNL_READ);
    reset();file.error_at=2049u;stream_case("body-sticky-ferror",PNL_TRAILING);
    reset();file.error_at=PNL_CONTAINER_BYTES;stream_case("EOF-ferror",PNL_TRAILING);
    reset();file.short_at=6144u;file.error_at=6144u;stream_case("read-error",PNL_READ);
    reset();file.close_error=1;stream_case("close-failure",PNL_CLOSE);
    reset();file.short_at=4096u;file.close_error=1;stream_case("short-and-close-failure",PNL_READ);
    reset();file.error_at=2049u;file.close_error=1;stream_case("ferror-and-close-failure",PNL_TRAILING);
    reset();file.over_read_at=4096u;stream_case("overreported-body-read",PNL_READ);
    reset();file.fail_open=1;stream_case("open-failure",PNL_OPEN);
    puts("STREAM BOUNDARIES PASS");
    return 0;
}

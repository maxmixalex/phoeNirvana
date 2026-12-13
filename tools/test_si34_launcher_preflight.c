/* SPDX-License-Identifier: MIT
 * Native C boundary tests with explicit fake ordinary-file callbacks.
 * No emulator, device, persistent file or actual stock-OS ownership claim.
 */
#include "pn_launcher_preflight.h"
#include "pnsc_transaction.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct fake_file {
    unsigned char header[2048];uint32_t bytes,position,opens,reads,closes;
    uint32_t fail_open,short_at,over_header,extra,read_error,close_error;
    uint32_t error_at,over_read_at,max_read,error_queries;
} file;
static unsigned char pristine[2048],identity[32];
static struct {unsigned char before[16],bytes[4096],after[16];} guarded_scratch;
#define scratch guarded_scratch.bytes
static unsigned cases;
static int32_t size_file(void *p,uint32_t *n) {(void)p;*n=file.bytes;return 0;}
static int32_t resize_file(void *p,uint32_t n) {(void)p;file.bytes=n;return 0;}
static int32_t sync_file(void *p) {(void)p;return 0;}
static int32_t read_at(void *p,uint32_t at,void *b,uint32_t n) {
    (void)p;memset(b,0,n);if(at==0&&n==2048)memcpy(b,file.header,n);return 0;
}
static int32_t write_at(void *p,uint32_t at,const void *b,uint32_t n) {
    (void)p;if(at==0&&n==2048)memcpy(file.header,b,n);return 0;
}
static void word(unsigned char *p,uint32_t v) {
    p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);p[2]=(unsigned char)(v>>16);p[3]=(unsigned char)(v>>24);
}
void *pn_fopen(const char *path,const char *mode) {
    assert(!strcmp(path,"/phoe-os.pnsc")&&!strcmp(mode,"rb"));file.opens++;
    return file.fail_open?0:&file;
}
uint32_t pn_fread(void *p,uint32_t element,uint32_t n,void *handle) {
    assert(handle==&file&&element==1&&n<=sizeof(scratch));file.reads++;
    assert((uintptr_t)p>=(uintptr_t)scratch&&
           (uintptr_t)p<=(uintptr_t)scratch+sizeof(scratch)-n);
    if(n>file.max_read)file.max_read=n;
    if(file.over_header&&file.position==0)return n+1;
    if(file.position<=file.over_read_at&&file.over_read_at-file.position<n)return n+1;
    if(file.position==file.bytes)return file.extra?1:0;
    if(n>file.bytes-file.position)n=file.bytes-file.position;
    /* A byte-position fault must survive changes to caller chunk boundaries. */
    if(file.position<=file.short_at&&file.short_at-file.position<n)n=file.short_at-file.position;
    memset(p,0,n);
    if(file.position<2048) {
        uint32_t k=2048-file.position;if(k>n)k=n;memcpy(p,file.header+file.position,k);
    }
    file.position+=n;return n;
}
int pn_ferror(void *handle) {
    assert(handle==&file);file.error_queries++;
    return file.read_error||file.position>=file.error_at;
}
int pn_fclose(void *handle) {assert(handle==&file);file.closes++;return file.close_error;}
static void *open_cb(void *o,const char *p) {(void)o;return pn_fopen(p,"rb");}
static uint32_t read_cb(void *o,void *f,void *p,uint32_t n) {(void)o;return pn_fread(p,1,n,f);}
static int32_t error_cb(void *o,void *f) {(void)o;return pn_ferror(f);}
static int32_t close_cb(void *o,void *f) {(void)o;return pn_fclose(f);}
static const struct pnl_read_io io={open_cb,read_cb,error_cb,close_cb};
static void reset(void) {
    memset(&file,0,sizeof(file));memcpy(file.header,pristine,2048);
    file.bytes=PNL_CONTAINER_BYTES;file.short_at=file.error_at=file.over_read_at=~0u;
    memset(&guarded_scratch,0xa5,sizeof(guarded_scratch));
}
static void scratch_unchanged_outside(void) {
    for(unsigned i=0;i<sizeof(guarded_scratch.before);i++) {
        assert(guarded_scratch.before[i]==0xa5);
        assert(guarded_scratch.after[i]==0xa5);
    }
}
static void expect(const char *name,int32_t expected) {
    struct pnl_observation o;int32_t r=pnl_check_existing(&io,0,scratch,sizeof(scratch),identity,&o);
    assert(r==expected&&o.result==expected&&file.opens==1);
    assert(file.closes==(file.fail_open?0u:1u));
    assert(o.bytes_read<=PNL_CONTAINER_BYTES&&o.read_calls<=PNL_CONTAINER_BYTES/2048+1);
    if(expected==PNL_OK)assert(o.header_valid&&o.exact_length&&o.close_succeeded&&o.bytes_read==PNL_CONTAINER_BYTES);
    if(file.close_error)assert(!o.close_succeeded);
    scratch_unchanged_outside();
    printf("PASS %s\n",name);cases++;
}
int main(void) {
    struct pnst_context transaction={0};struct pnst_io format={read_at,write_at,sync_file,size_file,resize_file};
    struct pnl_observation observation;struct pnl_read_io bad=io;
    for(unsigned i=0;i<16;i++)identity[i]=(unsigned char)(i+1);
    word(identity+16,PNL_CONTAINER_SECTORS);word(identity+20,PNL_CONTAINER_BYTES);word(identity+24,1);
    assert(pnst_format(&transaction,&format,0,identity,PNL_CONTAINER_SECTORS)==0);
    memcpy(pristine,file.header,2048);
    reset();expect("valid exact-length ordinary file",PNL_OK);
    reset();assert(pn_launcher_preflight("/launcher.tns",scratch,PNL_CONTAINER_BYTES,identity)==PNL_STOCK_HANDOFF_UNQUALIFIED);
    assert(file.closes==1&&file.position==PNL_CONTAINER_BYTES);puts("PASS good file still refuses unqualified handoff");cases++;
    reset();file.fail_open=1;expect("open failure",PNL_OPEN);
    reset();file.short_at=0;expect("short header",PNL_READ);
    reset();file.over_header=1;expect("overreported header read",PNL_READ);
    reset();file.short_at=8192;expect("short later read",PNL_READ);
    reset();file.extra=1;expect("trailing byte",PNL_TRAILING);
    reset();file.read_error=1;expect("original file error",PNL_READ);
    reset();file.close_error=1;expect("uncertain close",PNL_CLOSE);
    reset();file.header[52]^=1;expect("header CRC mismatch",PNL_HEADER);
    reset();file.header[2047]=1;expect("reserved header byte",PNL_HEADER);
    reset();identity[0]^=1;expect("wrong immutable UUID",PNL_HEADER);identity[0]^=1;
    reset();file.header[52]^=1;file.close_error=1;expect("first error retained after failed close",PNL_HEADER);
    reset();word(identity+24,2);assert(pnl_check_existing(&io,0,scratch,4096,identity,&observation)==PNL_ARGUMENT&&file.opens==0);word(identity+24,1);cases++;
    reset();word(identity+28,1);assert(pnl_check_existing(&io,0,scratch,4096,identity,&observation)==PNL_ARGUMENT&&file.opens==0);word(identity+28,0);cases++;
    reset();assert(pnl_check_existing(&io,0,scratch,4095,identity,&observation)==PNL_ARGUMENT&&file.opens==0);cases++;
    reset();assert(pnl_check_existing(&io,0,scratch,4096,scratch,&observation)==PNL_ARGUMENT&&file.opens==0);cases++;
    reset();bad.read=0;assert(pnl_check_existing(&bad,0,scratch,4096,identity,&observation)==PNL_ARGUMENT&&file.opens==0);cases++;
    reset();assert(pn_launcher_preflight("/launcher.tns",scratch,1,identity)==PNL_ARGUMENT&&file.opens==0);cases++;
    printf("TOTAL %u PASS\n",cases);return 0;
}

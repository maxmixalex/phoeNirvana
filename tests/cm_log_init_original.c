/* Host control-flow fixture for the exact archived C adapter. The native
 * LOGFS/LFTL/POSIX functions are explicit stubs, not an emulation of their
 * disk format, durability, scheduler or recovery behavior. No ARM runs. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static uintptr_t lookup(uint32_t address);
#include "legacy_logfile_host.inc"

struct handle { uint32_t pos; int open; };
static struct handle handles[16];
static unsigned handle_count,open_calls,write_calls,read_calls,flush_calls,close_calls;
static unsigned raw_creates,lookups,lftl_creates,format_calls,mount_calls,cases;
static unsigned short_write,fail_open,fail_flush,fail_close;
static int exists,err,open_errno,fail_end_seek,fail_tell,fail_raw,fail_lookup,fail_lftl;
static int format_result,mount_result,format_cut;
static uint32_t length;
static unsigned char media[LOG_BYTES+1],saved[LOG_BYTES+1];
static jmp_buf cut_boundary;

static void reset_session(void) {
    /* Discard only process-local adapter/stub state, retaining this fixture's
     * file bytes and length. This is not a hardware or whole-model reset. */
    backing=0;created=0;prepared=0;memset(handles,0,sizeof(handles));handle_count=0;
    open_calls=write_calls=read_calls=flush_calls=close_calls=0;
    raw_creates=lookups=lftl_creates=format_calls=mount_calls=0;
    short_write=fail_open=fail_flush=fail_close=0;
    err=0;open_errno=2;fail_end_seek=fail_tell=fail_raw=fail_lookup=fail_lftl=0;
    format_result=mount_result=format_cut=0;
}
static void fresh(void) { exists=0;length=0;memset(media,0,sizeof(media));reset_session(); }
static void existing(uint32_t n,unsigned char value) {
    assert(n<=sizeof(media));fresh();exists=1;length=n;memset(media,value,n);
}
static struct handle *checked(void *v) {
    struct handle *h=v;assert(h>=handles && h<handles+16 && h->open);return h;
}
static void *f_open(const char *name,const char *mode) {
    assert(!strcmp(name,"A:/phoe-log.bin"));++open_calls;
    if(open_calls==fail_open) { err=13;return 0; }
    if(!strcmp(mode,"r+b")) { if(!exists) { err=open_errno;return 0; } }
    else { assert(!strcmp(mode,"w+b"));exists=1;length=0; }
    assert(handle_count<16);struct handle *h=&handles[handle_count++];h->pos=0;h->open=1;return h;
}
static int f_close(void *v) { checked(v)->open=0;return ++close_calls==fail_close?-1:0; }
static int f_flush(void *v) { (void)checked(v);return ++flush_calls==fail_flush?-1:0; }
static int f_seek(void *v,int32_t offset,int whence) {
    struct handle *h=checked(v);
    if(whence==2) { assert(!offset);if(fail_end_seek)return -1;h->pos=length;return 0; }
    assert(whence==0 && offset>=0 && (uint32_t)offset<=LOG_BYTES);h->pos=(uint32_t)offset;return 0;
}
static int32_t f_tell(void *v) { return fail_tell?-1:(int32_t)checked(v)->pos; }
static uint32_t f_write(void *buffer,uint32_t size,uint32_t count,void *v) {
    struct handle *h=checked(v);assert(size==1 && count==PAGE && h->pos+count<=LOG_BYTES);
    ++write_calls;uint32_t n=write_calls==short_write?count-1:count;
    /* Immediate persistence is a declared file-level test outcome. It does
     * not simulate the NAND/barrier contract or assert a real crash prefix. */
    memcpy(media+h->pos,buffer,n);h->pos+=n;if(h->pos>length)length=h->pos;return n;
}
static uint32_t f_read(void *buffer,uint32_t size,uint32_t count,void *v) {
    struct handle *h=checked(v);assert(size==1 && h->pos+count<=length);++read_calls;
    memcpy(buffer,media+h->pos,count);h->pos+=count;return count;
}
static int *f_errno(void) { return &err; }
static int d_create(const char *name,const void *ops,const void *arg) {
    assert(!strcmp(name,"pnraw") && ops==&operations && !arg);++raw_creates;return fail_raw?-1:0;
}
static int d_lookup(const char *name,uint16_t *id) {
    assert(!strcmp(name,"pnraw"));++lookups;*id=17;return fail_lookup?-1:0;
}
static int l_create(const char *name,uint16_t parent,const void *args) {
    const uint32_t *v=args;assert(!strcmp(name,"pnlog") && parent==17 && v[0]==0 && v[1]==16);
    ++lftl_creates;return fail_lftl?-1:0;
}
static int d_get(uint32_t dev,void **context,uint32_t unused) {
    assert(dev==17 && !unused);*context=&backing;return 0;
}
static int d_set(uint32_t dev,void *context,uint32_t unused) {
    assert(dev==17 && !unused && (!context || context==&backing));return 0;
}
static int fs_format(const char *fs,const char *dev,const void *args) {
    assert(!strcmp(fs,"LOGFS") && !strcmp(dev,"pnlog") && !args);++format_calls;
    if(format_cut==1)longjmp(cut_boundary,1);
    if(format_cut==2) {
        /* Exercise the real C erase callback, with an explicitly synthetic
         * native request. No guess about original formatter order is made. */
        uint32_t range[2]={0,1};assert(raw_control(17,0x0c,range)==0);
        longjmp(cut_boundary,2);
    }
    return format_result;
}
static int fs_mount(const char *fs,const char *drive,const char *dev,const void *args) {
    assert(!strcmp(fs,"LOGFS") && !strcmp(drive,"L") && !strcmp(dev,"pnlog") && !args);
    ++mount_calls;return mount_result;
}
static uintptr_t lookup(uint32_t a) {
    switch(a) {
#define API(address,fn) case address:return (uintptr_t)&fn
    API(0x104245bc,f_open);API(0x1042403c,f_close);API(0x10424170,f_flush);
    API(0x10424954,f_seek);API(0x10424ab4,f_tell);API(0x10424bf4,f_write);
    API(0x10424760,f_read);API(0x1048e0e0,f_errno);API(0x10495c2c,d_create);
    API(0x104963bc,d_lookup);API(0x1008053c,l_create);API(0x10496140,d_get);
    API(0x10496224,d_set);API(0x104973fc,fs_format);API(0x1049a088,fs_mount);
#undef API
    default:fprintf(stderr,"Unexpected original API %08x\n",a);abort();
    }
}
static void record(const char *name) {
    ++cases;
    printf("{\"case\":\"%s\",\"passed\":true,\"length\":%u,\"prepared\":%u,\"created\":%u,\"writes\":%u,\"formats\":%u,\"mounts\":%u,\"reads\":%u}\n",
        name,length,prepared,created,write_calls,format_calls,mount_calls,read_calls);
}
static void assert_existing_skips_format(void) {
    reset_session();memcpy(saved,media,length);
    assert(pn_prepare_file_devices()==0 && prepared==1 && created==0);
    mount_result=-1;assert(pn_mount_logfs()==0 && format_calls==0 && mount_calls==1);
    assert(!write_calls && !read_calls && !memcmp(saved,media,length));
}
int main(void) {
    fresh();assert(pn_prepare_file_devices()==0 && prepared==1 && created==1);
    assert(length==LOG_BYTES && write_calls==1024 && flush_calls==1 && close_calls==1);
    assert(!format_calls && !mount_calls);record("prepared-before-any-format");
    assert(pn_mount_logfs()==1 && created==0 && format_calls==1 && mount_calls==1);
    record("new-file-native-success-stubs");

    fresh();assert(pn_prepare_file_devices()==0);assert_existing_skips_format();
    for(unsigned i=0;i<LOG_BYTES;++i)assert(media[i]==0xff);
    record("interrupted-after-prefill-before-formatter");

    for(int phase=1;phase<=2;++phase) {
        fresh();assert(pn_prepare_file_devices()==0);format_cut=phase;
        if(!setjmp(cut_boundary)) { (void)pn_mount_logfs();assert(!"expected test interruption"); }
        assert(format_calls==1 && created==1 && !mount_calls);
        assert_existing_skips_format();record(phase==1?"interrupted-at-formatter-entry":"interrupted-after-synthetic-formatter-erase");
    }
    for(int fail=0;fail<8;++fail) {
        fresh();
        if(fail==0)fail_flush=1;
        if(fail==1)fail_close=1;
        if(fail==2)fail_open=3;
        if(fail==3)fail_end_seek=1;
        if(fail==4)fail_tell=1;
        if(fail==5)fail_raw=1;
        if(fail==6)fail_lookup=1;
        if(fail==7)fail_lftl=1;
        assert(pn_prepare_file_devices()==-1 && length==LOG_BYTES && !format_calls);
        assert_existing_skips_format();
        static const char *names[]={"prefill-flush-error-full-length","prefill-close-error-full-length",
            "prefill-reopen-error-full-length","seek-error-full-length","tell-error-full-length",
            "raw-register-error-full-length","raw-lookup-error-full-length","LFTL-register-error-full-length"};
        record(names[fail]);
    }
    for(unsigned k=0;k<3;++k) {
        fresh();short_write=(unsigned[]){1,512,1024}[k];
        assert(pn_prepare_file_devices()==-1 && length<LOG_BYTES && !format_calls);
        reset_session();memcpy(saved,media,length);assert(pn_prepare_file_devices()==-1 && !prepared && !created);
        assert(!format_calls && !write_calls && !memcmp(saved,media,length));record("short-prefill-keeps-wrong-length-existing-file");
    }
    for(unsigned k=0;k<5;++k) {
        existing((uint32_t[]){0,1,PAGE,LOG_BYTES-1,LOG_BYTES+1}[k],0xa5);memcpy(saved,media,length);
        assert(pn_prepare_file_devices()==-1 && !format_calls && !write_calls && !memcmp(saved,media,length));
        record("existing-wrong-length-is-not-recreated");
    }
    existing(LOG_BYTES,0x5a);memcpy(saved,media,length);
    assert(pn_prepare_file_devices()==0 && !created && !write_calls && !read_calls);
    assert(pn_mount_logfs()==1 && !format_calls && mount_calls==1 && !memcmp(saved,media,length));
    record("existing-opaque-content-native-mount-success-stub");

    fresh();open_errno=13;assert(pn_prepare_file_devices()==-1 && !exists && open_calls==1);record("non-ENOENT-does-not-create");
    fresh();fail_open=2;assert(pn_prepare_file_devices()==-1 && !exists);record("creation-error-propagates");
    fresh();assert(pn_prepare_file_devices()==0);format_result=-1;
    assert(pn_mount_logfs()==0 && created==1 && !mount_calls);
    format_result=0;assert(pn_mount_logfs()==1 && format_calls==2 && created==0);record("same-session-formatter-error-retries-format");
    reset_session();assert(pn_prepare_file_devices()==0 && !created);assert(pn_mount_logfs()==1 && !format_calls);
    record("new-session-does-not-retain-format-attempt-history");
    fresh();assert(pn_prepare_file_devices()==0);mount_result=-1;
    assert(pn_mount_logfs()==0 && created==0 && format_calls==1);
    mount_result=0;assert(pn_mount_logfs()==1 && format_calls==1 && mount_calls==2);record("mount-failure-after-format-success-does-not-reformat");
    printf("{\"summary\":true,\"cases\":%u,\"native_LOGFS_executed\":false,\"guest_executed\":false,\"model_reset_simulated\":false}\n",cases);
    return 0;
}

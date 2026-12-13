/* SPDX-License-Identifier: MIT
 * Injectable ABI tests. Native addresses are never executed on this host. */
#include "pn_nest_cm24.h"
#include "pn_nest_handoff.h"
#include "pn_nest_rel31.h"
#include "../../src/native_app/pn_ndless_resource.h"
#include "pn_sram_layout.h"
#include "pn_platform_identity.h"
#include "pn_legacy_lcd_context.h"
#include "pn_compressed_launch.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define SIZE 4099u
struct object {int exists;char path[256];uint32_t bytes,revision;uint8_t data[SIZE];};
static struct object temp,target;
static uint8_t original[SIZE];
static uint32_t rel_bytes=SIZE;
static int error_number,fd_live,fd_write,fd_target,reads,writes,renames,unlinks,opens,closes;
static uint32_t position,total;
static int fail_write,fail_close,corrupt,low_battery,busy;
static unsigned lease_calls,lease_fail_at,poll_calls,poll_low_at;
static const char *expected_name="notes.tns";
static int32_t native_stat(const char *path,struct cm24_nuc_stat *s) {
    assert(!busy);
    struct object *o=temp.exists&&!strcmp(path,temp.path)?&temp:
        target.exists&&!strcmp(path,target.path)?&target:0;
    if(!o){error_number=2;return -1;}
    memset(s,0,sizeof(*s));s->mode=0x8000;s->dev=1;s->ino=o==&temp?2:3;
    s->bytes=o->bytes;s->mtime=s->ctime=o->revision;return 0;
}
static int32_t native_open(const char *path,uint32_t flags,uint32_t mode) {
    (void)mode;assert(!busy&&!fd_live);++opens;
    if(flags==0x32) {
        if((temp.exists&&!strcmp(path,temp.path))||(target.exists&&!strcmp(path,target.path))){error_number=17;return -1;}
        assert(!temp.exists);temp.exists=1;strcpy(temp.path,path);temp.bytes=0;temp.revision++;
        fd_write=1;fd_target=0;
    } else {
        assert(flags==1);fd_write=0;
        if(temp.exists&&!strcmp(path,temp.path))fd_target=0;
        else if(target.exists&&!strcmp(path,target.path))fd_target=1;
        else {error_number=2;return -1;}
    }
    fd_live=1;position=0;return 42;
}
static int32_t native_read(int32_t fd,void *out,uint32_t n) {
    assert(!busy&&fd==42&&fd_live&&!fd_write);++reads;
    struct object *o=fd_target?&target:&temp;uint32_t count=o->bytes-position;
    if(count>n)count=n;
    memcpy(out,o->data+position,count);position+=count;
    if(corrupt&&count)((uint8_t *)out)[0]^=1;
    return (int32_t)count;
}
static int32_t native_write(int32_t fd,const void *data,uint32_t n) {
    assert(!busy&&fd==42&&fd_live&&fd_write&&n<=1024&&position+n<=SIZE);++writes;
    uint32_t got=fail_write?n/2:n;
    memcpy(temp.data+position,data,got);position+=got;temp.bytes=position;++temp.revision;
    return (int32_t)got;
}
static int32_t native_close(int32_t fd){assert(!busy&&fd==42&&fd_live);++closes;if(fail_close)return -1;fd_live=0;return 0;}
static int32_t native_rename(const char *a,const char *b) {
    ++renames;assert(!busy&&!fd_live&&temp.exists&&!strcmp(a,temp.path));
    if(target.exists){error_number=17;return -1;}
    target=temp;strcpy(target.path,b);temp.exists=0;return 0;
}
static int32_t native_unlink(const char *path){(void)path;++unlinks;assert(0);return -1;}
static int32_t *errno_addr(void){return &error_number;}
static const struct cm24_file_api api={native_stat,native_open,native_read,native_write,native_close,native_rename,native_unlink,errno_addr};
static int source_read(void *o,const char *name,uint32_t off,void *out,uint32_t n,uint32_t *got) {
    (void)o;assert(!busy&&!strcmp(name,expected_name));assert(off<=total&&n<=1024);
    *got=total-off;if(*got>n)*got=n;memcpy(out,original+off,*got);return 0;
}
static int source_poll(void *o){(void)o;++poll_calls;return low_battery||(poll_low_at&&poll_calls>=poll_low_at)?PNNEST_LOW_BATTERY:0;}
static int source_lease(void *o){(void)o;++lease_calls;if(lease_fail_at&&lease_calls>=lease_fail_at)busy=1;return busy?PNNEST_BUSY:0;}
static int sync_native(void *o){(void)o;assert(!busy&&!fd_live);return 0;}
static int target_absent(void *o,const char *path) {
    (void)o;struct cm24_nuc_stat metadata;
    int rc=native_stat(path,&metadata);
    return !rc?PNNEST_CONFLICT:rc==-1&&error_number==2?0:PNNEST_IO;
}
static void init(uint32_t bytes) {
    memset(&temp,0,sizeof(temp));memset(&target,0,sizeof(target));
    fd_live=fd_write=fd_target=reads=writes=renames=unlinks=opens=closes=0;
    fail_write=fail_close=corrupt=low_battery=busy=0;total=bytes;rel_bytes=SIZE;
    lease_calls=lease_fail_at=poll_calls=poll_low_at=0;expected_name="notes.tns";
    for(uint32_t i=0;i<SIZE;i++)original[i]=(uint8_t)(i*19+7);
}
static void inbound_tests(void) {
    const struct pnnest_cm24_source source={source_read,source_poll,source_lease,0,target_absent,0};
    for(uint32_t n=0;n<=SIZE;n+=SIZE) {
        init(n);struct pnnest_cm24_copy c={0};
        assert(pnnest_cm24_copy_inbound(&c,&api,&source,"/native-user-docs/","notes.tns",n,sync_native,0)==PNNEST_PENDING_DURABILITY);
        assert(c.stage==6&&c.copied==n&&!c.faulted&&!unlinks&&!fd_live&&target.bytes==n);
        assert(!memcmp(target.data,original,n)&&!strcmp(target.path,"/native-user-docs/notes.tns"));
        assert(pnnest_cm24_copy_inbound(&c,&api,&source,"/native-user-docs/","notes.tns",n,sync_native,0)==PNNEST_CONFLICT);
        assert(renames==1&&!unlinks);
    }
    for(unsigned variant=0;variant<5;variant++) {
        init(SIZE);struct pnnest_cm24_copy c={0};
        if(variant==0)fail_write=1;
        if(variant==1)fail_close=1;
        if(variant==2)corrupt=1;
        if(variant==3)low_battery=1;
        if(variant==4)busy=1;
        assert(pnnest_cm24_copy_inbound(&c,&api,&source,"/native-user-docs","notes.tns",SIZE,sync_native,0)!=PNNEST_PENDING_DURABILITY);
        assert(!target.exists&&!unlinks);
        if(variant<3)assert(c.faulted);
        if(variant==1)assert(c.descriptor==42&&fd_live); /* uncertain close ownership retained */
        if(variant>=3)assert(!writes&&!opens);
    }
    init(SIZE);struct pnnest_cm24_copy complete={0};
    assert(pnnest_cm24_copy_inbound(&complete,&api,&source,"/native-user-docs","notes.tns",SIZE,sync_native,0)==PNNEST_PENDING_DURABILITY);
    unsigned leases=lease_calls,polls=poll_calls;
    for(unsigned boundary=1;boundary<=leases;boundary++) {
        init(SIZE);struct pnnest_cm24_copy cut={0};lease_fail_at=boundary;
        assert(pnnest_cm24_copy_inbound(&cut,&api,&source,"/native-user-docs","notes.tns",SIZE,sync_native,0)==PNNEST_BUSY);
        assert(!unlinks); /* every native callback asserts no access after lost lease */
        if(fd_live)assert(cut.descriptor==42&&cut.faulted);
        for(uint32_t i=0;i<SIZE;i++)assert(original[i]==(uint8_t)(i*19+7));
    }
    for(unsigned boundary=1;boundary<=polls;boundary++) {
        init(SIZE);struct pnnest_cm24_copy cut={0};poll_low_at=boundary;
        assert(pnnest_cm24_copy_inbound(&cut,&api,&source,"/native-user-docs","notes.tns",SIZE,sync_native,0)==PNNEST_LOW_BATTERY);
        assert(!unlinks&&!fd_live);
        if(target.exists)assert(target.bytes==SIZE&&!memcmp(target.data,original,SIZE));
    }
    init(1);struct pnnest_cm24_copy c={0};
    assert(pnnest_cm24_copy_inbound(&c,&api,&source,"/native-user-docs","dir/notes.tns",1,sync_native,0)==PNNEST_UNSUPPORTED);
    assert(!opens&&!writes);
    const char *names[]={"user notes.tns","中文笔记.tns","中文 Notes 1.tns","école.tns"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        init(77);struct pnnest_cm24_copy unicode={0};expected_name=names[i];
        assert(pnnest_cm24_copy_inbound(&unicode,&api,&source,"/native-user-docs",names[i],77,sync_native,0)==PNNEST_PENDING_DURABILITY);
        assert(target.bytes==77&&!memcmp(target.data,original,77));
        assert(!strcmp(target.path+18,names[i])&&!unlinks);
    }
    init(SIZE);struct pnnest_cm24_copy first={0};
    assert(pnnest_cm24_copy_inbound(&first,&api,&source,"/native-user-docs","notes.tns",SIZE,sync_native,0)==PNNEST_PENDING_DURABILITY);
    int previous_writes=writes,previous_renames=renames;
    struct pnnest_cm24_copy compared={0};
    assert(!pnnest_cm24_compare_inbound(&compared,&api,&source,"/native-user-docs","notes.tns",SIZE));
    assert(!memcmp(compared.digest,first.digest,32)&&!fd_live&&!unlinks&&writes==previous_writes&&renames==previous_renames);
    original[SIZE-1]^=1;
    assert(pnnest_cm24_compare_inbound(&compared,&api,&source,"/native-user-docs","notes.tns",SIZE)==PNNEST_CONFLICT);
    assert(!compared.faulted&&!fd_live&&!unlinks&&writes==previous_writes);original[SIZE-1]^=1;
    lease_calls=poll_calls=0;assert(!pnnest_cm24_compare_inbound(&compared,&api,&source,"/native-user-docs","notes.tns",SIZE));
    leases=lease_calls;polls=poll_calls;
    for(unsigned boundary=1;boundary<=leases;boundary++){
        compared=(struct pnnest_cm24_copy){0};busy=fd_live=0;lease_calls=0;lease_fail_at=boundary;
        assert(pnnest_cm24_compare_inbound(&compared,&api,&source,"/native-user-docs","notes.tns",SIZE)==PNNEST_BUSY);
        assert(!unlinks&&writes==previous_writes);
    }
    busy=fd_live=0;lease_fail_at=0;
    for(unsigned boundary=1;boundary<=polls;boundary++){
        compared=(struct pnnest_cm24_copy){0};poll_calls=0;poll_low_at=boundary;
        assert(pnnest_cm24_compare_inbound(&compared,&api,&source,"/native-user-docs","notes.tns",SIZE)==PNNEST_LOW_BATTERY);
        assert(!compared.faulted&&!fd_live&&!unlinks&&writes==previous_writes);
    }
}
static uint32_t setup_kind[3],setup_stats,setup_mkdirs,setup_syncs;
static int setup_error,setup_bad_return,setup_fail_make,setup_fail_sync;
static const char *const setup_paths[]={"/native-user-docs","/native-user-docs/phoeNirvana","/native-user-docs/phoeNirvana/nest"};
static unsigned setup_index(const char *path) {
    for(unsigned i=0;i<3;i++)if(!strcmp(path,setup_paths[i]))return i;
    assert(0);return 0;
}
static int setup_read_kind(void *unused,const char *path,uint32_t *kind) {
    (void)unused;
    assert(!busy);++setup_stats;unsigned i=setup_index(path);
    if(setup_error)return setup_bad_return?PNNEST_ABSENT:PNNEST_IO;
    if(!setup_kind[i])return PNNEST_ABSENT;
    *kind=setup_kind[i]==0x4000?PNNEST_DIRECTORY:PNNEST_REGULAR;return 0;
}
static int setup_make(void *unused,const char *path) {
    (void)unused;assert(!busy);unsigned i=setup_index(path);
    assert(i&&setup_kind[i-1]==0x4000&&!setup_kind[i]);++setup_mkdirs;
    if(setup_fail_make==(int)setup_mkdirs)return PNNEST_IO;
    setup_kind[i]=0x4000;return 0;
}
static int setup_sync(void *unused){(void)unused;assert(!busy);++setup_syncs;return setup_fail_sync?PNNEST_IO:0;}
static void setup_init(void) {
    init(0);setup_kind[0]=0x4000;setup_kind[1]=setup_kind[2]=0;
    setup_stats=setup_mkdirs=setup_syncs=0;setup_error=setup_bad_return=setup_fail_make=setup_fail_sync=0;
}
static int setup_call(char *path,uint32_t *created) {
    const struct pnnest_cm24_source guard={0,source_poll,source_lease,0,0,0};
    return pnnest_cm24_prepare_queue(&guard,"/native-user-docs/",path,
        setup_read_kind,setup_make,setup_sync,0,created);
}
static int choice_result,choice_calls;
static int choose_return(void *unused){(void)unused;++choice_calls;return choice_result;}
static void setup_and_return_tests(void) {
    char path[256];uint32_t created,ready;
    assert(!pnnest_cm24_queue_path("/",path)&&!strcmp(path,"/phoeNirvana/nest"));
    assert(!pnnest_cm24_queue_path("/中文 Notes/",path)&&!strcmp(path,"/中文 Notes/phoeNirvana/nest"));
    assert(!pnnest_cm24_legacy_queue_path("/中文 Notes/",path)&&!strcmp(path,"/中文 Notes/nest"));
    assert(pnnest_cm24_queue_path("/docs/../other",path)==PNNEST_INVALID);
    assert(pnnest_cm24_queue_path("A:\\documents",path)==PNNEST_INVALID);
    setup_init();assert(!setup_call(path,&created));unsigned boundaries=lease_calls;
    assert(created==2&&setup_mkdirs==2&&setup_syncs==2&&!strcmp(path,setup_paths[2]));
    setup_mkdirs=setup_syncs=poll_calls=0;low_battery=1;
    assert(!setup_call(path,&created)&&!created&&!setup_mkdirs&&!setup_syncs&&!poll_calls);
    for(unsigned kind=0;kind<3;kind++) {
        setup_init();setup_kind[1]=setup_kind[2]=0x4000;setup_kind[kind]=0x8000;
        assert(setup_call(path,&created)==PNNEST_CONFLICT&&!setup_mkdirs&&!setup_syncs);
    }
    for(unsigned code=0;code<3;code++) {
        setup_init();setup_error=code==0?5:2;setup_bad_return=code==1;
        assert(setup_call(path,&created)==PNNEST_IO&&!setup_mkdirs&&!setup_syncs);
    }
    setup_init();low_battery=1;
    assert(setup_call(path,&created)==PNNEST_LOW_BATTERY&&!setup_mkdirs&&!setup_syncs);
    setup_init();setup_fail_make=1;
    assert(setup_call(path,&created)==PNNEST_IO&&!created&&!setup_kind[1]);
    setup_init();setup_fail_make=2;
    assert(setup_call(path,&created)==PNNEST_IO&&created==1&&setup_kind[1]==0x4000&&!setup_kind[2]&&setup_syncs==1);
    setup_init();setup_fail_sync=1;
    assert(setup_call(path,&created)==PNNEST_IO&&created==1&&setup_kind[1]==0x4000);
    for(unsigned cut=1;cut<=boundaries;cut++) {
        setup_init();lease_fail_at=cut;
        assert(setup_call(path,&created)==PNNEST_BUSY);
        assert(!unlinks); /* All native callbacks reject access after loss. */
    }
    const int affirmatives[]={0x13ef,0,0x13f0,-1,PNNEST_LOW_BATTERY};
    for(unsigned i=0;i<sizeof(affirmatives)/sizeof(affirmatives[0]);i++) {
        choice_calls=0;choice_result=affirmatives[i];ready=99;
        int rc=pnnest_cm24_return_outcome(PNNEST_LOW_BATTERY,0,choose_return,0,&ready);
        assert(choice_calls==1&&ready==(i==0)&&rc==(i==0?0:PNNEST_CANCELLED));
    }
    const int hard[]={PNNEST_IO,PNNEST_BUSY,PNNEST_CORRUPT,PNNEST_INVALID,PNNEST_CANCELLED};
    for(unsigned i=0;i<sizeof(hard)/sizeof(hard[0]);i++) {
        choice_calls=0;choice_result=0x13ef;ready=99;
        assert(pnnest_cm24_return_outcome(hard[i],1,choose_return,0,&ready)==hard[i]);
        assert(!choice_calls&&!ready);
    }
    assert(!pnnest_cm24_return_outcome(PNNEST_PENDING_DURABILITY,0,choose_return,0,&ready)&&ready);
    const int resource[]={PNNEST_NO_SPACE,PNNEST_NO_MEMORY};
    for(unsigned i=0;i<2;i++) {
        choice_calls=0;choice_result=0x13ef;
        assert(pnnest_cm24_return_outcome(resource[i],0,choose_return,0,&ready)==resource[i]&&!ready&&!choice_calls);
        assert(!pnnest_cm24_return_outcome(resource[i],1,choose_return,0,&ready)&&ready&&choice_calls==1);
        choice_result=0;
        assert(pnnest_cm24_return_outcome(resource[i],1,choose_return,0,&ready)==PNNEST_CANCELLED&&!ready);
    }
}
static unsigned rel_calls,rel_opened,rel_closed,rel_dir_closed,rel_cursor;
static char actual_path[256];
static unsigned rel_lease_calls,rel_lease_fail_at,rel_lost;
static int rel_lower_failure,rel_missing_receipt,rel_attribute_error,rel_attribute_override;
static int rel_journal_fixture,rel_parent_cursor,rel_journal_long,rel_end_failure;
#define JHEX "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
static const char *journal_names[]={"notes.tns", ".pnnest-1-" JHEX "-0.jrn",
    ".pnnest-1-gaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0.jrn",
    ".pnnest-1-" JHEX "-4.jrn", ".pnnest-2-" JHEX "-p.jrn", "unrelated.tns"};
static int rel_lease(void *o,uint32_t epoch){(void)o;assert(epoch==83);++rel_lease_calls;
    if(rel_lease_fail_at&&rel_lease_calls>=rel_lease_fail_at)rel_lost=1;
    return rel_lost?PNNEST_BUSY:0;}
static void rel_info(void *v) {
    uint8_t *p=v;memset(p,0,320);strcpy((char *)p+13,rel_cursor?"system.tns":"notes.tns");
    p[0x10d]=rel_cursor?4:0;p[0x120]=(uint8_t)SIZE;p[0x121]=(uint8_t)(SIZE>>8);
    if(rel_parent_cursor){strcpy((char*)p+13,rel_journal_long?"unrelated.tns":journal_names[rel_cursor]);
        p[0x10d]=rel_cursor==4?16:0;p[0x120]=(uint8_t)(100+rel_cursor);p[0x121]=0;}
}
static int32_t rel_first(void *v,const char *path,uint32_t sequence,int32_t *lower_status){assert(!rel_lost&&sequence);++rel_calls;strcpy(actual_path,path);rel_parent_cursor=rel_journal_fixture&&(!strcmp(path,"D:\\User Files\\App\\*")||!strcmp(path,"A:\\*"));rel_cursor=0;rel_info(v);if(!rel_missing_receipt)*lower_status=rel_lower_failure;return rel_lower_failure?PNNEST_REL31_END:0;}
static int32_t rel_next(void *v,uint32_t sequence,int32_t *lower_status){assert(!rel_lost&&sequence);++rel_calls;if(++rel_cursor==(rel_parent_cursor?(rel_journal_long?513:6):2)){if(!rel_missing_receipt)*lower_status=rel_lower_failure?rel_lower_failure:18;return PNNEST_REL31_END;}rel_info(v);if(!rel_missing_receipt)*lower_status=rel_lower_failure;return rel_lower_failure?PNNEST_REL31_END:0;}
static int32_t rel_end(void *v){(void)v;assert(!rel_lost);++rel_calls;++rel_dir_closed;return rel_end_failure?PNNEST_IO:0;}
static int32_t rel_open(uint32_t dev,const char *path,uint32_t flags,uint32_t mode) {
    assert(!rel_lost&&!dev&&!flags&&mode==0x100);++rel_calls;++rel_opened;strcpy(actual_path,path);position=0;return 3;
}
static int32_t rel_seek(int32_t fd,int32_t off,uint32_t whence){assert(!rel_lost&&fd==3);++rel_calls;position=whence==2?rel_bytes:(uint32_t)off;return (int32_t)position;}
static int32_t rel_read(int32_t fd,void *out,uint32_t n){assert(!rel_lost&&fd==3);++rel_calls;uint32_t got=rel_bytes-position;if(got>n)got=n;if(got){assert(position+got<=SIZE);memcpy(out,original+position,got);}position+=got;return (int32_t)got;}
static int32_t rel_close(int32_t fd){assert(!rel_lost&&fd==3);++rel_calls;++rel_closed;return 0;}
static int32_t rel_attributes(uint8_t *attributes,const char *path) {
    assert(!rel_lost);++rel_calls;size_t n=strlen(path);
    *attributes=rel_attribute_override?(uint8_t)rel_attribute_override:
        (n>=4&&!strcmp(path+n-4,"nest"))||(rel_journal_fixture&&(!strcmp(path,"D:\\User Files\\App")||!strcmp(path,"A:\\")))?0x30:0x20;
    return rel_attribute_error;
}
static const struct pnnest_rel31_api rel={rel_first,rel_next,rel_end,rel_open,rel_seek,rel_read,rel_close,rel_attributes};
static void rel_tests(void) {
    init(SIZE);struct pnnest_rel31 s={0};struct pnnest_rel31_request q={0};
    assert(!pnnest_rel31_bind(&s,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
    q.operation=PNNEST_REL31_LIST;q.sequence=1;assert(!pnnest_rel31_request(&s,&q));
    assert(!strcmp(actual_path,"D:\\User Files\\App\\nest\\*")&&!strcmp(q.path,"notes.tns"));
    assert(q.kind==PNNEST_REGULAR&&q.size==SIZE&&q.next_cursor==1);
    q.path[0]=0;q.cursor=1;q.sequence=2;assert(!pnnest_rel31_request(&s,&q));assert(q.kind==PNNEST_OTHER);
    q.path[0]=0;q.cursor=2;q.sequence=3;assert(pnnest_rel31_request(&s,&q)==PNNEST_ABSENT);
    assert(rel_dir_closed==3);
    q.operation=PNNEST_REL31_READ;q.sequence=4;q.offset=100;q.bytes=1024;q.expected_size=SIZE;strcpy(q.path,"notes.tns");
    assert(!pnnest_rel31_request(&s,&q));assert(q.returned==1024&&!memcmp(q.data,original+100,1024));
    assert(rel_opened==rel_closed&&s.opened==s.closed);
    q.sequence=5;q.offset=SIZE;q.bytes=1;assert(!pnnest_rel31_request(&s,&q)&&!q.returned);
    unsigned before=rel_calls;q.sequence=6;strcpy(q.path,"../notes.tns");assert(pnnest_rel31_request(&s,&q)==PNNEST_INVALID&&rel_calls==before);
    q.sequence=7;strcpy(q.path,"notes.tns");q.bytes=1025;assert(pnnest_rel31_request(&s,&q)==PNNEST_INVALID&&rel_calls==before);
    q.sequence=7;q.bytes=1;assert(pnnest_rel31_request(&s,&q)==PNNEST_INVALID); /* no request replay */
    for(unsigned op=PNNEST_REL31_LIST;op<=PNNEST_REL31_READ;op++) {
        unsigned boundaries=0;
        for(unsigned cut=0;!cut||cut<=boundaries;cut++) {
            struct pnnest_rel31 owner={0};struct pnnest_rel31_request request={0};
            rel_lease_calls=rel_lost=0;rel_lease_fail_at=cut;
            assert(!pnnest_rel31_bind(&owner,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
            request.operation=op;request.sequence=1;
            if(op==PNNEST_REL31_READ){strcpy(request.path,"notes.tns");request.bytes=1024;request.expected_size=SIZE;}
            int result=pnnest_rel31_request(&owner,&request);
            if(!cut){assert(!result);boundaries=rel_lease_calls;}
            else {assert(result==PNNEST_IO&&owner.faulted&&owner.closed<=owner.opened);}
        }
    }
    rel_lost=rel_lease_fail_at=0;
    for(unsigned variant=0;variant<5;variant++) {
        struct pnnest_rel31 owner={0};struct pnnest_rel31_request request={0};
        rel_lower_failure=variant==0?5:0;rel_missing_receipt=variant==1;
        rel_attribute_error=variant==2?-3000:variant==3?PNNEST_REL31_END:0;
        rel_attribute_override=variant==4?0x20:0;
        assert(!pnnest_rel31_bind(&owner,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
        request.operation=PNNEST_REL31_LIST;request.sequence=1;
        unsigned opened_before=rel_opened;
        int result=pnnest_rel31_request(&owner,&request);
        assert(result==(variant<3?PNNEST_IO:variant==3?PNNEST_ABSENT:PNNEST_CONFLICT));
        assert(owner.faulted==(variant<3)&&rel_opened==opened_before);
        if(variant==1)assert(owner.opened==owner.closed); /* invalid receipt still closes owned cursor */
    }
    rel_lower_failure=rel_missing_receipt=rel_attribute_error=rel_attribute_override=0;
}
static void rel_journal_tests(void) {
    struct pnnest_rel31 s={0};struct pnnest_rel31_request q={0};
    rel_journal_fixture=1;
    assert(!pnnest_rel31_bind(&s,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
    q.operation=PNNEST_REL31_LIST;q.sequence=1;
    assert(!pnnest_rel31_request(&s,&q)&&!strcmp(q.path,"notes.tns"));
    q.operation=PNNEST_REL31_JOURNALS;q.sequence=2;q.path[0]=0;
    assert(!pnnest_rel31_request(&s,&q));
    assert(!strcmp(q.path,journal_names[1])&&q.kind==PNNEST_REGULAR&&q.size==101&&q.next_cursor==2);
    assert(!strcmp(actual_path,"D:\\User Files\\App\\*")&&!strcmp(s.queue_root,"D:\\User Files\\App\\nest\\"));
    q.operation=PNNEST_REL31_READ;q.sequence=3;strcpy(q.path,"notes.tns");q.bytes=1;q.expected_size=SIZE;
    assert(!pnnest_rel31_request(&s,&q)&&q.returned==1&&q.data[0]==original[0]);
    unsigned before=rel_calls;q.sequence=2;
    assert(pnnest_rel31_request(&s,&q)==PNNEST_INVALID&&rel_calls==before&&s.last_sequence==3);
    memset(&q,0,sizeof(q));q.operation=PNNEST_REL31_JOURNALS;q.sequence=4;q.cursor=2;
    assert(!pnnest_rel31_request(&s,&q));
    assert(!strcmp(q.path,journal_names[4])&&q.kind==PNNEST_DIRECTORY&&q.size==104&&q.next_cursor==5);
    q.sequence=5;q.cursor=5;q.path[0]=0;
    assert(pnnest_rel31_request(&s,&q)==PNNEST_ABSENT&&s.opened==s.closed);
    for(unsigned bad=0;bad<4;bad++){
        memset(&q,0,sizeof(q));q.operation=PNNEST_REL31_JOURNALS;q.sequence=6+bad;
        if(!bad)strcpy(q.path,"../other");else if(bad==1)q.offset=1;else if(bad==2)q.bytes=1;else q.expected_size=1;
        before=rel_calls;assert(pnnest_rel31_request(&s,&q)==PNNEST_INVALID&&rel_calls==before&&s.last_sequence==q.sequence);
    }
    memset(&q,0,sizeof(q));q.operation=PNNEST_REL31_JOURNALS;q.sequence=10;q.cursor=512;before=rel_calls;
    assert(pnnest_rel31_request(&s,&q)==PNNEST_LIMIT&&rel_calls==before);
    q.sequence=11;q.cursor=0;rel_journal_long=1;
    assert(pnnest_rel31_request(&s,&q)==PNNEST_LIMIT&&s.opened==s.closed);
    assert(rel_cursor==511);rel_journal_long=0;
    for(unsigned root=0;root<2;root++){
        struct pnnest_rel31 owner={0};memset(&q,0,sizeof(q));
        assert(!pnnest_rel31_bind(&owner,&rel,root?"A:\\nest\\":"D:\\User Files\\App\\nest\\",83,rel_lease,0));
        q.operation=PNNEST_REL31_JOURNALS;q.sequence=1;assert(!pnnest_rel31_request(&owner,&q));
        assert(!strcmp(actual_path,root?"A:\\*":"D:\\User Files\\App\\*")&&owner.opened==owner.closed);
    }
    unsigned boundaries=0;
    for(unsigned cut=0;!cut||cut<=boundaries;cut++){
        struct pnnest_rel31 owner={0};memset(&q,0,sizeof(q));rel_lease_calls=rel_lost=0;rel_lease_fail_at=cut;
        assert(!pnnest_rel31_bind(&owner,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
        q.operation=PNNEST_REL31_JOURNALS;q.sequence=1;int result=pnnest_rel31_request(&owner,&q);
        if(!cut){assert(!result);boundaries=rel_lease_calls;}else assert(result==PNNEST_IO&&owner.faulted&&owner.closed<=owner.opened);
    }
    rel_lost=rel_lease_fail_at=0;
    for(unsigned failure=0;failure<4;failure++){
        struct pnnest_rel31 owner={0};memset(&q,0,sizeof(q));
        rel_lower_failure=failure==0?5:0;rel_missing_receipt=failure==1;rel_end_failure=failure==2;rel_attribute_error=failure==3?-3000:0;
        assert(!pnnest_rel31_bind(&owner,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
        q.operation=PNNEST_REL31_JOURNALS;q.sequence=1;
        assert(pnnest_rel31_request(&owner,&q)==PNNEST_IO&&owner.faulted);
        if(failure==1)assert(owner.opened==owner.closed);
    }
    rel_journal_fixture=rel_parent_cursor=rel_lower_failure=rel_missing_receipt=rel_end_failure=rel_attribute_error=0;
}
static uint32_t independent_crc(struct pnnest_handoff *r) {
    uint32_t crc=~0u;uint8_t *p=(uint8_t *)r;
    for(unsigned i=0;i<sizeof(*r);i++) {
        crc^=i>=24&&i<32?0:p[i];
        for(unsigned b=0;b<8;b++)crc=(crc>>1)^((crc&1)?0xedb88320u:0u);
    }
    return ~crc;
}
static void resource_route_tests(void){
    init(SIZE);rel_bytes=PNND_RESOURCE_BYTES;rel_lost=rel_lease_fail_at=0;
    struct pnnest_rel31 s={0};struct pnnest_rel31_request q={0};
    assert(!pnnest_rel31_bind(&s,&rel,"D:\\User Files\\App\\nest\\",83,rel_lease,0));
    q.operation=PNNEST_REL31_READ;q.sequence=1;q.bytes=17;q.expected_size=PNND_RESOURCE_BYTES;
    assert(!pnnest_rel31_resource_request(&s,&q)&&q.returned==17);
    assert(!strcmp(actual_path,"D:\\User Files\\App\\ndless\\ndless_resources.tns"));
    assert(!memcmp(q.data,original,17)&&s.opened==s.closed);
    unsigned before=rel_calls;
    assert(pnnest_rel31_resource_request(&s,&q)==PNNEST_INVALID&&rel_calls==before);
    for(unsigned bad=0;bad<6;bad++){
        memset(&q,0,sizeof(q));q.operation=PNNEST_REL31_READ;q.sequence=2;q.bytes=1;q.expected_size=PNND_RESOURCE_BYTES;
        if(bad==0)q.operation=PNNEST_REL31_LIST;
        if(bad==1)q.operation=PNNEST_REL31_JOURNALS;
        if(bad==2)strcpy(q.path,"../ndless/ndless_resources.tns");
        if(bad==3)q.path[255]='x';
        if(bad==4)q.expected_size--;
        if(bad==5)q.cursor=1;
        assert(pnnest_rel31_resource_request(&s,&q)==PNNEST_INVALID&&rel_calls==before);
    }
    memset(&q,0,sizeof(q));q.operation=PNNEST_REL31_READ;q.sequence=2;q.bytes=1;
    q.expected_size=q.offset=PNND_RESOURCE_BYTES;
    assert(!pnnest_rel31_resource_request(&s,&q)&&!q.returned&&s.opened==s.closed);
    rel_bytes=SIZE;
}
static void handoff_tests(void) {
    uint8_t context[PN_BOOT_CONTEXT_BYTES];memset(context,0x5a,sizeof(context));
    struct pnnest_handoff *h=(void *)(context+PNNEST_HANDOFF_OFFSET);
    assert(PN_LCD_BOOT_OFFSET+PN_LCD_BOOT_BYTES==PN_PLATFORM_IDENTITY_OFFSET);
    assert(PN_PLATFORM_IDENTITY_OFFSET+PN_PLATFORM_IDENTITY_BYTES==PNNEST_HANDOFF_OFFSET);
    assert(PNNEST_HANDOFF_OFFSET+sizeof(*h)==sizeof(context));
    assert(PN_BOOT_CONTEXT_SRAM+sizeof(context)<=PN_BOOT_RECORD);
    assert(PN_SRAM_STATUS+PN_SRAM_STATUS_BYTES<=PN_BOOT_CONTEXT_SRAM);
    assert(8192+sizeof(context)+sizeof(struct pn_quiesce_diagnostic)<=10240);
    assert(!pnnest_handoff_capture(h,sizeof(context),"/user/App/phoeNirvana.tns","/native-docs/",0x102dc6b0));
    assert(pnnest_handoff_valid(h,sizeof(context),0x102dc6b0));
    assert(!strcmp(h->launcher_queue,"/user/App/nest/")&&!strcmp(h->host_documents,"/native-docs"));
    for(unsigned i=0;i<PNNEST_HANDOFF_OFFSET;i++)assert(context[i]==0x5a);
    struct pnnest_handoff saved=*h;
    h->version=1;h->crc32=independent_crc(h);h->commit=h->magic^h->crc32;
    assert(!pnnest_handoff_valid(h,sizeof(context),0x102dc6b0));*h=saved;
    for(unsigned i=0;i<sizeof(*h);i++){((uint8_t *)h)[i]^=1;assert(!pnnest_handoff_valid(h,sizeof(context),0x102dc6b0));*h=saved;}
    assert(!pnnest_handoff_valid(h,0x4e0,0x102dc6b0));assert(!pnnest_handoff_valid(h,sizeof(context),0x102f0a10));
    assert(pnnest_handoff_capture(h,sizeof(context),h->launcher_queue,"/docs",0x102dc6b0));
    assert(pnnest_handoff_capture(h,sizeof(context),"/user/../app.tns","/docs",0x102dc6b0));
    assert(pnnest_handoff_capture(h,0x4e0,"/app.tns","/docs",0x102dc6b0));
    assert(!pnnest_handoff_capture(h,sizeof(context),"/app.tns","/docs",0x102dc6b0));
    assert(!strcmp(h->launcher_queue,"/nest/"));
    uint32_t authority[528/4]={0};
    assert(pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,authority,sizeof(authority),83));
    /* Independent fixture represents a producer-observed native conversion;
     * this host test does not claim the fixed-address producer executed. */
    memset(h->launcher_queue,0,256);memset(h->host_documents,0,256);
    strcpy(h->launcher_queue,"A:\\user\\App\\nest\\");strcpy(h->host_documents,"A:\\native-docs\\");
    h->reserved=1;h->crc32=independent_crc(h);h->commit=h->magic^h->crc32;
    assert(pnnest_handoff_valid(h,sizeof(context),0x102dc6b0));
    assert(pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,authority,524,83));
    assert(pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,authority,sizeof(authority),0));
    assert(pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,h,sizeof(authority),83));
    assert(!pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,authority,sizeof(authority),83));
    assert(authority[0]==0x414e4e50&&authority[1]==2&&authority[2]==83&&authority[3]==528);
    assert(!strcmp((char *)authority+16,h->launcher_queue));
    assert(!strcmp((char *)authority+272,h->host_documents));
    assert(pnnest_handoff_install_authority(h,sizeof(context),0x102dc6b0,authority,sizeof(authority),83));
    memset(h,0,sizeof(*h));assert(!pnnest_handoff_valid(h,sizeof(context),0x102dc6b0));
}
int main(void){inbound_tests();setup_and_return_tests();rel_tests();rel_journal_tests();resource_route_tests();handoff_tests();puts("{\"status\":\"PASS\",\"source_deletes\":0,\"handoff_corruption_offsets\":544,\"fixed_resource_read\":true,\"queue_setup_and_return_choice\":true,\"native_OS_executed\":false}");return 0;}

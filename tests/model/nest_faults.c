/* SPDX-License-Identifier: MIT
 * Host-only fault oracle. Volatile/durable source and destination stores are
 * independent; reset discards volatile state. No firmware/device execution. */
#include "pn_nest.h"
#include "pn_nest_lifecycle.h"
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CAP 65539u
struct file { int exists;struct pnnest_metadata m;uint8_t data[CAP]; };
struct destination { struct file temp,target;uint8_t record[4][PNNEST_RECORD_BYTES];int present[4]; };
struct fixture {
    struct file source,durable_source;
    struct destination dst,durable_dst;
    struct pnnest_roots roots;
    struct pnnest_context ctx;
    char path[256];
    uint8_t outside_source[79],outside_dest[79];
    uint64_t serial;
    unsigned calls,mutations,removes,cut,mode,max_read,max_write;
    int lease,weak_dst,weak_src,poll_result,failure_code,corrupt_readback,lie_barrier;
    int case_conflict,nested_unsupported;
    jmp_buf reset;
};
static struct fixture f;
static unsigned cases,cuts;
static char sha_vector[65];
static struct pnnest_token token(struct fixture *p) {
    struct pnnest_token t={{0}};uint64_t n=++p->serial;
    for(unsigned i=0;i<8;i++)t.bytes[i]=(uint8_t)(n>>(i*8));
    t.bytes[15]=0x91;return t;
}
static int eq(const void *a,const void *b,size_t n){return !memcmp(a,b,n);}
static int begin(struct fixture *p) {
    ++p->calls;
    if(p->calls==p->cut) {
        if(p->mode==1)return p->failure_code;
        if(p->mode==3)longjmp(p->reset,1);
    }
    return 0;
}
static void persist_prefix(void *durable,const void *volatile_store,size_t size) {
    uint8_t *d=durable;const uint8_t *v=volatile_store;size_t changes=0,applied=0;
    for(size_t i=0;i<size;i++)if(d[i]!=v[i])++changes;
    for(size_t i=0;i<size&&applied<(changes+1)/2;i++)if(d[i]!=v[i]){d[i]=v[i];++applied;}
}
static int end(struct fixture *p) {
    if(p->calls==p->cut) {
        if(p->mode==2)return p->failure_code;
        if(p->mode==4)longjmp(p->reset,1);
        if(p->mode==5) {
            persist_prefix(&p->durable_dst,&p->dst,sizeof(p->dst));
            persist_prefix(&p->durable_source,&p->source,sizeof(p->source));
            longjmp(p->reset,1);
        }
        if(p->mode==6) {
            p->durable_dst=p->dst;p->durable_source=p->source;
            longjmp(p->reset,1);
        }
    }
    return 0;
}
#define BEGIN struct fixture *p=v;int fault=begin(p);if(fault)return fault
#define END return end(p)
static void mutate(struct fixture *p){++p->mutations;}
static void changed(struct fixture *p,struct file *x) {x->m.id.revision=token(p);}
static void makefile(struct fixture *p,struct file *x,unsigned bytes) {
    memset(x,0,sizeof(*x));x->exists=1;x->m.kind=PNNEST_REGULAR;x->m.bytes=bytes;
    x->m.id.object=token(p);changed(p,x);
    for(unsigned i=0;i<bytes;i++)x->data[i]=(uint8_t)(i*37+(i>>8));
}
static void init(unsigned bytes) {
    memset(&f,0,sizeof(f));f.failure_code=PNNEST_IO;
    f.roots.source_volume=token(&f);f.roots.source_root=token(&f);
    f.roots.target_volume=token(&f);f.roots.target_root=token(&f);
    strcpy(f.path,"report.tns");makefile(&f,&f.source,bytes);f.durable_source=f.source;
    memset(f.outside_source,0xa5,sizeof(f.outside_source));
    memset(f.outside_dest,0x5a,sizeof(f.outside_dest));
}
static int acquire(void *v,uint32_t direction,struct pnnest_roots *r) {
    BEGIN;(void)direction;
    if(p->lease)return PNNEST_BUSY;
    if(p->nested_unsupported&&strchr(p->path,'/'))return PNNEST_UNSUPPORTED;
    /* Acquisition failure must not take ownership, including injected after
     * failure. Real acquire implementations must unwind before failure. */
    fault=end(p);if(fault)return fault;
    p->lease=1;*r=p->roots;return 0;
}
static int release(void *v){BEGIN;p->lease=0;END;}
static int poll(void *v){BEGIN;if(p->poll_result)return p->poll_result;END;}
static struct file *select_file(struct fixture *p,uint32_t where) {
    if(where==PNNEST_SOURCE)return &p->source;
    if(where==PNNEST_TEMP)return &p->dst.temp;
    assert(where==PNNEST_TARGET);return &p->dst.target;
}
static int stat_file(void *v,uint32_t where,const char *path,const struct pnnest_token *tx,struct pnnest_metadata *m) {
    BEGIN;assert(p->lease);assert(!strcmp(path,p->path));(void)tx;
    if(where==PNNEST_TARGET&&p->case_conflict)return PNNEST_CONFLICT;
    struct file *x=select_file(p,where);if(!x->exists)return PNNEST_ABSENT;
    *m=x->m;END;
}
static int new_tx(void *v,struct pnnest_token *tx){BEGIN;mutate(p);*tx=token(p);END;}
static int journal_read(void *v,const char *path,uint32_t slot,void *data,uint32_t n) {
    BEGIN;assert(!strcmp(path,p->path));assert(slot<4&&n==PNNEST_RECORD_BYTES);
    if(!p->dst.present[slot])return PNNEST_ABSENT;
    memcpy(data,p->dst.record[slot],n);END;
}
static int journal_create(void *v,const char *path,uint32_t slot,const void *data,uint32_t n) {
    BEGIN;assert(!strcmp(path,p->path));assert(slot<4&&n==PNNEST_RECORD_BYTES);
    if(p->dst.present[slot])return PNNEST_CONFLICT;
    mutate(p);p->dst.present[slot]=1;memcpy(p->dst.record[slot],data,n);END;
}
static int journal_remove(void *v,const char *path,const struct pnnest_token *tx) {
    BEGIN;assert(!strcmp(path,p->path));
    for(unsigned i=0;i<4;i++)if(p->dst.present[i]&&!eq(p->dst.record[i]+192,tx,16))return PNNEST_CONFLICT;
    mutate(p);memset(p->dst.present,0,sizeof(p->dst.present));END;
}
static int prepare_temp(void *v,const struct pnnest_token *tx,const struct pnnest_identity *expected,struct pnnest_metadata *m) {
    BEGIN;struct file *x=&p->dst.temp;
    if(expected) {
        if(!x->exists||!eq(&x->m.id,expected,48)||!eq(&x->m.id.owner,tx,16))return PNNEST_CONFLICT;
        mutate(p);x->m.bytes=0;changed(p,x);
    } else {
        if(x->exists)return PNNEST_CONFLICT;
        mutate(p);makefile(p,x,0);x->m.id.owner=*tx;
    }
    *m=x->m;END;
}
static int write_temp(void *v,const struct pnnest_token *tx,const struct pnnest_token *object,uint32_t off,const void *data,uint32_t n) {
    BEGIN;struct file *x=&p->dst.temp;
    assert(n<=PNNEST_BUFFER_BYTES&&off<=CAP&&n<=CAP-off);
    if(!x->exists||!eq(object,&x->m.id.object,16)||!eq(tx,&x->m.id.owner,16))return PNNEST_CONFLICT;
    mutate(p);memcpy(x->data+off,data,n);if(off+n>x->m.bytes)x->m.bytes=off+n;
    changed(p,x);if(n>p->max_write)p->max_write=n;END;
}
static int seal_temp(void *v,const struct pnnest_token *tx,struct pnnest_metadata *m) {
    BEGIN;assert(eq(tx,&p->dst.temp.m.id.owner,16));*m=p->dst.temp.m;END;
}
static int read_at(void *v,uint32_t where,const char *path,const struct pnnest_token *tx,const struct pnnest_identity *id,uint32_t off,void *data,uint32_t n,uint32_t *got) {
    BEGIN;(void)tx;assert(!strcmp(path,p->path));assert(n<=PNNEST_BUFFER_BYTES);
    struct file *x=select_file(p,where);
    if(!x->exists||!eq(id,&x->m.id,48))return PNNEST_CONFLICT;
    assert(off<=x->m.bytes);*got=x->m.bytes-off;if(*got>n)*got=n;
    memcpy(data,x->data+off,*got);
    if(p->corrupt_readback&&where==PNNEST_TEMP&&*got)((uint8_t *)data)[0]^=1;
    if(n>p->max_read)p->max_read=n;
    END;
}
static int publish(void *v,const char *path,const struct pnnest_token *tx,const struct pnnest_identity *id) {
    BEGIN;assert(!strcmp(path,p->path));
    if(p->dst.target.exists||!p->dst.temp.exists||!eq(id,&p->dst.temp.m.id,48)||!eq(tx,&id->owner,16))return PNNEST_CONFLICT;
    mutate(p);p->dst.target=p->dst.temp;p->dst.temp.exists=0;END;
}
static int remove_source(void *v,const char *path,const struct pnnest_identity *id) {
    BEGIN;assert(!strcmp(path,p->path));
    if(!p->source.exists||!eq(id,&p->source.m.id,48))return PNNEST_CONFLICT;
    assert(!p->weak_dst&&!p->weak_src);mutate(p);++p->removes;p->source.exists=0;END;
}
static int sync_dst(void *v) {
    BEGIN;
    if(p->weak_dst)return PNNEST_PENDING_DURABILITY;
    if(!p->lie_barrier)p->durable_dst=p->dst;
    END;
}
static int sync_src(void *v) {
    BEGIN;if(p->weak_src)return PNNEST_PENDING_DURABILITY;
    p->durable_source=p->source;END;
}
static const struct pnnest_io io={acquire,release,poll,stat_file,new_tx,journal_read,
    journal_create,journal_remove,prepare_temp,write_temp,seal_temp,read_at,publish,
    remove_source,sync_dst,sync_src};
static int transfer(void) {return pnnest_transfer(&f.ctx,&io,&f,PNNEST_INBOUND,f.path);}
static int complete(const struct file *x,unsigned bytes) {
    if(!x->exists||x->m.bytes!=bytes)return 0;
    for(unsigned i=0;i<bytes;i++)if(x->data[i]!=(uint8_t)(i*37+(i>>8)))return 0;
    return 1;
}
static int durable_copy(unsigned bytes) {
    return complete(&f.durable_source,bytes)||complete(&f.durable_dst.target,bytes)||
        complete(&f.durable_dst.temp,bytes);
}
static void outside_unchanged(void) {
    for(unsigned i=0;i<79;i++){assert(f.outside_source[i]==0xa5);assert(f.outside_dest[i]==0x5a);}
}
static void reboot(void) {
    f.source=f.durable_source;f.dst=f.durable_dst;f.lease=0;
    memset(&f.ctx,0,sizeof(f.ctx));f.cut=f.mode=0;
}
static void healthy(unsigned bytes) {
    init(bytes);assert(transfer()==0);assert(!f.source.exists);
    assert(complete(&f.durable_dst.target,bytes));assert(!f.dst.temp.exists);
    for(unsigned i=0;i<4;i++)assert(!f.dst.present[i]);
    assert(f.removes==1&&f.max_read<=1024&&f.max_write<=1024);
    unsigned writes=f.mutations;assert(transfer()==PNNEST_ABSENT);assert(writes==f.mutations);
    reboot();assert(transfer()==PNNEST_ABSENT);assert(writes==f.mutations);
    outside_unchanged();++cases;
}
static void matrix(void) {
    init(2051);assert(transfer()==0);unsigned count=f.calls;
    for(unsigned mode=1;mode<=6;mode++)for(unsigned cut=1;cut<=count;cut++) {
        init(2051);f.cut=cut;f.mode=mode;
        if(!setjmp(f.reset))(void)transfer();
        assert(durable_copy(2051));outside_unchanged();
        reboot();int rc=transfer();
        assert(rc==0||rc==PNNEST_ABSENT||rc==PNNEST_CORRUPT||rc==PNNEST_CONFLICT);
        assert(durable_copy(2051));outside_unchanged();++cuts;
    }
    for(unsigned reason=0;reason<2;reason++)for(unsigned mode=1;mode<=2;mode++)for(unsigned cut=1;cut<=count;cut++) {
        init(2051);f.cut=cut;f.mode=mode;f.failure_code=reason?PNNEST_NO_MEMORY:PNNEST_NO_SPACE;
        (void)transfer();assert(durable_copy(2051));outside_unchanged();
        reboot();int rc=transfer();assert(rc==0||rc==PNNEST_ABSENT);
        assert(durable_copy(2051));++cuts;
    }
    ++cases;
}
static void paths(void) {
    static const char *bad[]={"","/a","a/","a//b","../a","a/../b","a/./b","a\\b","A:a",".hidden","a.","a ",
        "phoeNirvana/x","SYSTEM/x","PNCZ/image","launcher.tns","backup/file","transaction/x","a.pnsc","a.TCC2","a.tmp","a.bak","a.pn34tmp.tns","a.pn34bak.tns",
        "School/a.tCo2","a.tct2","a.Tcc","a.tco","a.TMO","a.tmc","a.tno","a.tnc",
        "a.TCO2.tns","a.tCc2.TnS","a.tct2.tns.tns","a.tcc.tns","a.TCO.TNS","a.tmo.tns",
        "a.tmc.tns","a.tno.tns","School/升级.tNc.tns",
        "a?b","a*b","a\001b","\xc0\xaf","\xed\xa0\x80","\xf4\x90\x80\x80","\xe2\x80\xae""evil","a/b/c/d/e/f/g/h/i"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        init(17);assert(!pnnest_path_valid(bad[i]));
        assert(pnnest_transfer(&f.ctx,&io,&f,1,bad[i])==PNNEST_INVALID);assert(!f.calls&&!f.mutations);
    }
    const char *good[]={"report.tns","笔记.tns","café.tns","café.tns","emoji-😀.tns","School/数学/练习.tns",
        "TCO2.tns","School/notes.tco2.example.tns","file.tns.tns","a.tco23.tns","x.tccx.tns"};
    for(unsigned i=0;i<sizeof(good)/sizeof(*good);i++) {
        init(33);strcpy(f.path,good[i]);assert(pnnest_path_valid(f.path));assert(transfer()==0);
    }
    char huge[257];memset(huge,'x',256);huge[256]=0;assert(!pnnest_path_valid(huge));
    init(7);strcpy(f.path,"School/essay.tns");f.nested_unsupported=1;
    assert(transfer()==PNNEST_UNSUPPORTED&&!f.mutations);++cases;
}
static void controls(void) {
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    assert(f.source.exists&&f.dst.target.exists&&!f.removes);
    for(unsigned i=0;i<32;i++)snprintf(sha_vector+i*2,3,"%02x",f.dst.record[2][208+i]);
    unsigned writes=f.mutations;assert(transfer()==PNNEST_PENDING_DURABILITY);
    assert(writes==f.mutations&&f.source.exists);reboot();assert(f.source.exists);
    f.weak_dst=0;assert(transfer()==0);++cases;
    init(77);f.weak_src=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    assert(f.source.exists&&!f.removes);++cases;
    init(77);makefile(&f,&f.dst.target,77);f.durable_dst=f.dst;
    struct pnnest_identity target=f.dst.target.m.id;
    assert(transfer()==PNNEST_CONFLICT&&!f.mutations);
    assert(eq(&target,&f.dst.target.m.id,48)&&f.source.exists);++cases;
    init(77);f.case_conflict=1;assert(transfer()==PNNEST_CONFLICT&&!f.mutations);++cases;
    init(77);f.source.m.kind=PNNEST_OTHER;
    assert(transfer()==PNNEST_UNSUPPORTED&&!f.mutations);++cases;
    for(int reason=PNNEST_CANCELLED;reason<=PNNEST_LOW_BATTERY;reason++) {
        init(77);f.poll_result=reason;assert(transfer()==reason&&!f.mutations);++cases;
    }
    init(77);f.corrupt_readback=1;assert(transfer()==PNNEST_CORRUPT);
    assert(f.source.exists&&!f.dst.target.exists&&!f.removes&&f.ctx.faulted);
    writes=f.mutations;assert(transfer()==PNNEST_BUSY&&f.mutations==writes);++cases;
    /* Same bytes/name, different source generation must NOT be deleted. */
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    changed(&f,&f.source);f.durable_source=f.source;f.weak_dst=0;
    assert(transfer()==PNNEST_CONFLICT&&f.source.exists&&!f.removes);++cases;
    /* Same bytes/name, different destination generation is also foreign. */
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    changed(&f,&f.dst.target);f.weak_dst=0;
    assert(transfer()==PNNEST_CONFLICT&&f.source.exists&&!f.removes);++cases;
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    f.dst.target.m.id.object=token(&f);f.weak_dst=0;
    assert(transfer()==PNNEST_CONFLICT&&f.source.exists&&!f.removes);++cases;
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    f.roots.target_volume=token(&f);f.weak_dst=0;
    writes=f.mutations;assert(transfer()==PNNEST_CONFLICT&&writes==f.mutations);++cases;
    /* Torn/newer record never falls back to an older valid generation. */
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    f.dst.record[2][30]^=1;f.weak_dst=0;
    writes=f.mutations;assert(transfer()==PNNEST_CORRUPT&&writes==f.mutations&&f.source.exists);++cases;
    init(77);f.weak_dst=1;assert(transfer()==PNNEST_PENDING_DURABILITY);
    f.dst.present[1]=0;f.weak_dst=0;
    writes=f.mutations;assert(transfer()==PNNEST_CORRUPT&&writes==f.mutations&&f.source.exists);++cases;
    /* Negative control deliberately violates strong barrier contract. The
     * independent oracle MUST detect loss; disabling the oracle is not pass. */
    init(77);f.lie_barrier=1;assert(transfer()==0);
    assert(!durable_copy(77));++cases;
}
static unsigned queue_calls,queue_items,queue_direction,document_cancel,confirmed,closed_documents,shutdown_calls;
static int next_item(void *v,uint32_t direction,uint64_t *cursor,char *path,uint32_t n) {
    struct fixture *p=v;++queue_calls;assert(direction==queue_direction);
    if(direction==PNNEST_OUTBOUND)assert(closed_documents);
    assert(!shutdown_calls);
    if(*cursor>=queue_items)return PNNEST_ABSENT;
    if(queue_items>1) {
        if(*cursor)assert(complete(&p->dst.target,17));
        memset(&p->dst,0,sizeof(p->dst));memset(&p->durable_dst,0,sizeof(p->durable_dst));
        makefile(p,&p->source,17);p->durable_source=p->source;
        snprintf(p->path,sizeof(p->path),"file%u.tns",(unsigned)*cursor);
    }
    assert(n>strlen(p->path));strcpy(path,p->path);++*cursor;return 0;
}
static int32_t ret_confirm(void *v){(void)v;return confirmed?1:0;}
static int32_t ret_documents(void *v){(void)v;if(document_cancel)return 1;closed_documents=1;return 0;}
static int32_t ret_stage(void *v){(void)v;assert(closed_documents);++shutdown_calls;return 0;}
static uint32_t ret_verify(void *v){(void)v;return PNRET_REQUIRED_PROOF;}
static void ret_restart(void *v){(void)v;++shutdown_calls;}
static const struct pnret_ops ret_ops={ret_confirm,ret_documents,ret_stage,ret_stage,
    ret_stage,ret_stage,ret_stage,ret_verify,ret_restart};
static void lifecycle(void) {
    struct pnnest_queue q={&f.ctx,&io,&f,next_item};struct pnnest_queue_report report;
    init(17);queue_calls=0;queue_items=0;queue_direction=PNNEST_INBOUND;shutdown_calls=0;
    assert(pnnest_after_mount(&q,&report)==0&&!f.mutations&&!f.calls&&queue_calls==1);
    init(17);queue_calls=0;queue_items=3;
    assert(pnnest_after_mount(&q,&report)==0&&report.moved==3&&report.visited==3&&queue_calls==4);
    ++cases;
    for(unsigned variant=0;variant<6;variant++) {
        init(17);queue_calls=0;queue_items=1;queue_direction=PNNEST_OUTBOUND;
        closed_documents=shutdown_calls=document_cancel=0;confirmed=1;
        struct pnret_receipt receipt={0};assert(!pnret_initialize(&receipt));
        struct pnnest_return r={&ret_ops,0,&q,{0}};
        if(variant==1)document_cancel=1;
        if(variant==2)confirmed=0;
        if(variant==3)f.weak_dst=1;
        if(variant==4)f.poll_result=PNNEST_LOW_BATTERY;
        if(variant==5)f.corrupt_readback=1;
        int rc=pnnest_return_request(&receipt,&r);
        if(variant==1||variant==2) {
            assert(rc==PNRET_CANCELLED&&!queue_calls&&!f.mutations&&!shutdown_calls);
        } else if(variant==4||variant==5) {
            assert(rc==PNRET_DOCUMENT_FAILED&&!shutdown_calls&&f.source.exists);
            if(variant==5)assert(receipt.state==PNRET_BLOCKED);
        } else {
            assert(rc==PNRET_RESTART_RETURNED&&shutdown_calls==6&&queue_calls==2);
            if(variant==3)assert(r.nest_report.pending==1&&f.source.exists);
            else assert(r.nest_report.moved==1&&!f.source.exists);
        }
        ++cases;
    }
}
int main(void) {
    healthy(0);healthy(1);healthy(1024);healthy(1025);healthy(CAP);
    matrix();paths();controls();lifecycle();
    printf("{\"status\":\"PASS\",\"cases\":%u,\"fault_cuts\":%u,\"context_bytes\":%zu,\"buffer_bytes\":%u,\"negative_control_detected\":true,\"sha256_77_bytes\":\"%s\",\"native_OS_executed\":false}\n",
        cases,cuts,sizeof(struct pnnest_context),PNNEST_BUFFER_BYTES,sha_vector);
    return 0;
}

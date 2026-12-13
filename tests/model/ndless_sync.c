/* SPDX-License-Identifier: MIT
 * Resource-sync integration with an independent volatile/durable file store.
 * No OS, native application, calculator resource or hardware is executed. */
#include "../../src/native_app/pn_ndless_sync.h"
#include "../../src/native_app/pn_ndless_resource.h"
#include "../../src/nest/pn_nest.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BYTES 2301u
#define DIR "/documents/ndless"
#define TARGET DIR "/" PNND_RESOURCE_NAME
#define TEMP TARGET PNSV_TEMP_SUFFIX
struct file {unsigned present,size,version;char name[128];unsigned char data[4096];};
static struct file live[10],durable[10];
static unsigned char source[BYTES],bounce[1024];
static unsigned position[10],opened[10],writes,syncs,prepares,source_reads,polls;
static int error_number,source_missing,short_write,bad_close,corrupt_read,no_space;
static unsigned fail_sync,fail_poll,after_effect;
static const struct pnsv_fingerprint expected={BYTES,{
 0x29,0x89,0x68,0x88,0xef,0xfb,0x28,0x89,0xd5,0xac,0xe5,0x9d,0x7e,0xbf,0x89,0xba,
 0xb8,0x9d,0x48,0x22,0x76,0x7a,0x75,0x31,0xd4,0xbe,0x04,0xf3,0x4c,0x44,0xbe,0x43}};
static int index_of(const char*name){for(unsigned i=0;i<10;i++)if(live[i].present&&!strcmp(live[i].name,name))return (int)i;return -1;}
static void create(const char*name,const void*data,unsigned bytes){
    assert(index_of(name)<0&&bytes<=4096);
    for(unsigned i=0;i<10;i++)if(!live[i].present){
        memset(&live[i],0,sizeof(live[i]));live[i].present=1;live[i].size=bytes;live[i].version=1;
        strcpy(live[i].name,name);if(bytes)memcpy(live[i].data,data,bytes);return;}
    assert(0);
}
static int32_t stat_file(const char*name,struct cm24_nuc_stat*s){
    int i=index_of(name);if(i<0){error_number=2;return -1;}
    memset(s,0,sizeof(*s));s->dev=1;s->ino=(uint32_t)i+1;s->mode=0x8000;
    s->bytes=live[i].size;s->mtime=s->ctime=live[i].version;return 0;
}
static int32_t open_file(const char*name,uint32_t flags,uint32_t mode){
    (void)mode;int i=index_of(name);
    if(flags==0x32){if(i>=0){error_number=17;return -1;}create(name,0,0);i=index_of(name);}
    else assert(flags==1);
    if(i<0){error_number=2;return -1;}
    assert(!opened[i]);opened[i]=1;position[i]=0;return i+10;
}
static int32_t read_file(int32_t fd,void*out,uint32_t n){
    int i=fd-10;assert(i>=0&&i<10&&opened[i]&&position[i]<=live[i].size);
    unsigned count=live[i].size-position[i];if(count>n)count=n;
    memcpy(out,live[i].data+position[i],count);position[i]+=count;
    if(corrupt_read&&count&&!strcmp(live[i].name,TEMP))((unsigned char*)out)[0]^=1;
    return (int32_t)count;
}
static int32_t write_file(int32_t fd,const void*data,uint32_t n){
    int i=fd-10;assert(i>=0&&i<10&&opened[i]&&position[i]+n<=4096);writes++;
    unsigned count=short_write&&!strcmp(live[i].name,TEMP)?n/2:n;
    memcpy(live[i].data+position[i],data,count);position[i]+=count;
    live[i].size=position[i];live[i].version++;return (int32_t)count;
}
static int32_t close_file(int32_t fd){
    int i=fd-10;assert(i>=0&&i<10&&opened[i]);
    if(bad_close&&!strcmp(live[i].name,TEMP))return -1;
    opened[i]=0;return 0;
}
static int32_t rename_file(const char*a,const char*b){
    int i=index_of(a);if(i<0){error_number=2;return -1;}
    if(index_of(b)>=0){error_number=17;return -1;}
    assert(!opened[i]);strcpy(live[i].name,b);return 0;
}
static int32_t unlink_file(const char*name){
    assert(strcmp(name,DIR "/ndless.cfg.tns")&&strcmp(name,DIR "/startup/marker.tns"));
    int i=index_of(name);if(i<0){error_number=2;return -1;}assert(!opened[i]);live[i].present=0;return 0;
}
static int32_t*err(void){return &error_number;}
static const struct cm24_file_api files={stat_file,open_file,read_file,write_file,close_file,rename_file,unlink_file,err};
static int source_read(void*unused,uint32_t off,void*out,uint32_t n,uint32_t*got){
    (void)unused;source_reads++;if(source_missing)return PNNEST_ABSENT;
    assert(off<=BYTES&&n<=1024);*got=BYTES-off;if(*got>n)*got=n;
    if(*got)memcpy(out,source+off,*got);
    return 0;
}
static int poll(void*unused){(void)unused;return ++polls==fail_poll?PNNEST_LOW_BATTERY:0;}
static int lease(void*unused){(void)unused;return 0;}
static int prepare(void*unused,const char*directory){(void)unused;assert(!strcmp(directory,DIR));prepares++;return no_space?PNNEST_NO_SPACE:0;}
static int sync_store(void*unused){
    (void)unused;syncs++;for(unsigned i=0;i<10;i++)assert(!opened[i]);
    if(syncs==fail_sync&&!after_effect)return PNNEST_IO;
    memcpy(durable,live,sizeof(live));return syncs==fail_sync?PNNEST_IO:0;
}
static const struct pnnd_sync_api api={&files,source_read,poll,lease,prepare,sync_store};
static void reset(int old){
    memset(live,0,sizeof(live));memset(opened,0,sizeof(opened));
    for(unsigned i=0;i<BYTES;i++)source[i]=(unsigned char)(i*23+(i>>6));
    if(old)create(TARGET,"previous complete resource",26);
    create(DIR "/ndless.cfg.tns","user config",11);create(DIR "/startup/marker.tns","user program",12);
    memcpy(durable,live,sizeof(live));writes=syncs=prepares=source_reads=polls=0;
    source_missing=short_write=bad_close=corrupt_read=no_space=0;fail_sync=fail_poll=after_effect=0;
}
static void unchanged_users(void){
    int c=index_of(DIR "/ndless.cfg.tns"),s=index_of(DIR "/startup/marker.tns");
    assert(c>=0&&s>=0&&live[c].size==11&&!memcmp(live[c].data,"user config",11));
    assert(live[s].size==12&&!memcmp(live[s].data,"user program",12));
}
static int complete_file(const char*name,int old){
    int i=index_of(name);if(i<0)return 0;
    return old?(live[i].size==26&&!memcmp(live[i].data,"previous complete resource",26)):
        live[i].size==BYTES&&!memcmp(live[i].data,source,BYTES);
}
static int complete_target(int old){return complete_file(TARGET,old);}
static int run(void){return pnnd_sync_resource(&api,0,DIR,bounce,&expected);}
int main(void){
    for(unsigned old=0;old<2;old++){
        reset(old);assert(run()==PNNEST_OK&&complete_target(0)&&index_of(TEMP)<0);unchanged_users();
        unsigned baseline_syncs=syncs;writes=syncs=prepares=0;
        assert(run()==PNNEST_OK&&!writes&&!syncs&&!prepares);unchanged_users();
        source_missing=1;
        assert(run()==PNNEST_ABSENT&&!writes&&!syncs&&!prepares&&complete_target(0));
        source_missing=0;
        for(unsigned effect=0;effect<2;effect++)for(unsigned cut=1;cut<=baseline_syncs;cut++){
            reset(old);fail_sync=cut;after_effect=effect;assert(run()==PNNEST_IO);unchanged_users();
            memcpy(live,durable,sizeof(live));memset(opened,0,sizeof(opened));fail_sync=0;
            assert(complete_target(0)||complete_target(1)||
                (old?complete_file(TARGET PNSV_BACKUP_SUFFIX,1):index_of(TARGET)<0));
            assert(run()==PNNEST_OK&&complete_target(0));unchanged_users();
            assert(index_of(DIR "/" PNSV_INTENT_NAME)<0&&index_of(TEMP)<0);
        }
    }
    reset(1);source_missing=1;
    int missing=run();
    assert(missing==PNNEST_ABSENT&&missing!=PNNEST_OK&&!writes&&!syncs&&!prepares&&complete_target(1));
    reset(1);source[BYTES-1]^=1;assert(run()==PNNEST_CONFLICT&&!writes&&!syncs&&!prepares&&complete_target(1));
    reset(1);no_space=1;assert(run()==PNNEST_NO_SPACE&&!writes&&!syncs&&complete_target(1));
    reset(1);fail_poll=5;assert(run()==PNNEST_LOW_BATTERY&&complete_target(1));unchanged_users();
    reset(1);create(TEMP,"unowned",7);assert(run()==PNNEST_CONFLICT&&!writes&&complete_target(1));
    assert(live[index_of(TEMP)].size==7&&!memcmp(live[index_of(TEMP)].data,"unowned",7));
    reset(1);short_write=1;assert(run()==PNNEST_IO&&complete_target(1));unchanged_users();
    reset(1);bad_close=1;assert(run()==PNNEST_IO&&complete_target(1));unchanged_users();
    reset(1);corrupt_read=1;assert(run()==PNNEST_CORRUPT&&complete_target(1));unchanged_users();
    puts("{\"status\":\"PASS\",\"old_resource_preserved_on_prepublication_failure\":true,\"identical_resource_writes\":0,\"config_and_startup_preserved\":true,\"sync_failure_recovery\":true,\"native_OS_executed\":false}");
    return 0;
}

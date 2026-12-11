/* SPDX-License-Identifier: MIT
 * Original-ARM filesystem component probe. The fixture supplies a single-task
 * lease and explicit power result; these are not production admission checks.
 * The production setup algorithm and original attributes/mkdir run. The sync
 * callback is only counted; production namespace sync is qualified separately.
 */
#include "pn_nest_cm24.h"
#define FN(type,address) ((type)(uintptr_t)(address))
uint32_t setup_created,setup_mkdir_calls,setup_sync_calls,setup_poll_calls;
char setup_path[256];
static uint32_t low;
static int lease(void *unused){(void)unused;return 0;}
static int poll(void *unused){(void)unused;++setup_poll_calls;return low?PNNEST_LOW_BATTERY:0;}
static int kind(void *unused,const char *path,uint32_t *result) {
    (void)unused;char native[256];uint32_t n=0;uint8_t attributes=0;
    while(path[n]&&n<253)n++;
    if(path[n])return PNNEST_LIMIT;
    native[0]='A';native[1]=':';
    for(uint32_t i=0;i<=n;i++)native[i+2]=path[i]=='/'?'\\':path[i];
    int32_t rc=FN(int32_t (*)(uint8_t *,const char *),0x104cca6cu)(&attributes,native);
    if(rc)return rc==-3024?PNNEST_ABSENT:PNNEST_IO;
    *result=(attributes&14)?PNNEST_OTHER:(attributes&16)?PNNEST_DIRECTORY:PNNEST_REGULAR;
    return 0;
}
static int make(void *unused,const char *path) {
    (void)unused;char native[256];uint32_t n=0;
    while(path[n]&&n<253)n++;
    if(path[n])return PNNEST_LIMIT;
    native[0]='A';native[1]=':';
    for(uint32_t i=0;i<=n;i++)native[i+2]=path[i]=='/'?'\\':path[i];
    ++setup_mkdir_calls;
    int32_t rc=FN(int32_t (*)(const char *),0x104cbfdcu)(native);
    return rc==0?0:rc==-3025?PNNEST_CONFLICT:PNNEST_IO;
}
static int sync(void *unused){(void)unused;++setup_sync_calls;return 0;}
int setup_probe(const char *documents,uint32_t low_power) {
    const struct pnnest_cm24_source guard={0,poll,lease,0,0,0};
    low=low_power;setup_mkdir_calls=setup_sync_calls=setup_poll_calls=0;
    return pnnest_cm24_prepare_queue(&guard,documents,setup_path,kind,make,sync,0,&setup_created);
}

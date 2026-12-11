/* SPDX-License-Identifier: MIT */
#include "../../src/launcher_v2/pn_nest_setup_capacity31.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *documents="/documents/";
    const char *actual="//documents/phoenirvana/launcher-r7.tns";
    const char *normalized=(const char *)1;
    char queue[256];struct pnnest_handoff record;
    memset(&record,0xcc,sizeof(record));
    assert(pnnest_handoff_capture(&record,PNNEST_BOOT_CONTEXT_BYTES,actual,documents,0x102dc6b0u)==-6101);
    assert(pnnest_launcher_argument31(actual,documents,&normalized)==0&&normalized==actual+1);
    assert(pnnest_handoff_capture(&record,PNNEST_BOOT_CONTEXT_BYTES,normalized,documents,0x102dc6b0u)==0);
    assert(pnnest_launcher_queue(normalized,queue)==0&&!strcmp(queue,"/documents/phoenirvana/nest/"));
    const char *single="/documents/phoenirvana/launcher-r7.tns";
    assert(pnnest_launcher_argument31(single,documents,&normalized)==0&&normalized==single);
    const char *upper="//DOCUMENTS/phoenirvana/launcher-r7.tns";
    assert(pnnest_launcher_argument31(upper,documents,&normalized)==0&&normalized==upper+1);
    const char *bad[]={"","/","//","///documents/phoenirvana/launcher.tns",
        "////documents/phoenirvana/launcher.tns","//host/documents/launcher.tns",
        "//documents2/launcher.tns","//documents.evil/launcher.tns","//Documents:device/launcher.tns",
        "A:/documents/launcher.tns","file:///documents/launcher.tns","documents/launcher.tns",
        "/outside/launcher.tns","/documents","/documents/",
        "//documents//launcher.tns","//documents/../launcher.tns","//documents/./launcher.tns",
        "//documents/parent/../../launcher.tns","//documents/a\\b/launcher.tns",
        "//documents/device:/launcher.tns","//documents/name /launcher.tns"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        normalized=(const char *)1;
        assert(pnnest_launcher_argument31(bad[i],documents,&normalized)==-6101&&normalized==(const char *)1);
    }
    char long_name[256];memset(long_name,'x',sizeof(long_name));long_name[0]=long_name[1]='/';
    assert(pnnest_launcher_argument31(long_name,documents,&normalized)==-6101);
    assert(pnnest_launcher_argument31(actual,"/",&normalized)==-6101);
    assert(pnnest_launcher_argument31(actual,"/documents2/",&normalized)==-6101);
    assert(pnnest_launcher_argument31(actual,documents,0)==-6101);
    assert(pnnest_launcher_argument31(0,documents,&normalized)==-6101);
    assert(pnnest_launcher_argument31(actual,0,&normalized)==-6101);
    puts("Nest Launcher argument cases passed: actual double slash, old refusal, strict namespace and path negatives");
    return 0;
}

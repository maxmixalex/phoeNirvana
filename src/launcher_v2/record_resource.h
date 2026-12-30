/* SPDX-License-Identifier: MIT */
#ifndef PN_RECORD_RESOURCE_H
#define PN_RECORD_RESOURCE_H
#include "../native_app/pn_ndless_resource.h"
#include <string.h>
extern void* pn_fopen(const char*, const char*);
extern int pn_ferror(void*), pn_fclose(void*);
extern uint32_t pn_fread(void*, uint32_t, uint32_t, void*);
/* Use the same absolute directory as the selected disk. No search path
 * and no cross-record fallback. */
static inline void* open_resource(const char* live) {
    char path[160];
    unsigned dir = 0;
    for (unsigned i = 0; live[i]; ++i)
        if (live[i] == '/')
            dir = i + 1;
    static const char file[] = "ndless/" PNND_RESOURCE_NAME;
    if (!dir || dir + sizeof file > sizeof path)
        return 0;
    memcpy(path, live, dir);
    memcpy(path + dir, file, sizeof file);
    return pn_fopen(path, "rb");
}

#endif

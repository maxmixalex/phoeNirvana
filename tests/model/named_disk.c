/* SPDX-License-Identifier: MIT */
#include "pn_cx_disk.h"
#include "pn_instance.h"
#include <assert.h>
#include <string.h>

int main(void) {
    char path[128];
    assert(pn_instance_path(path, "A:\\documents\\demo\\nest\\", 0));
    assert(!strcmp(path, "A:\\documents\\demo\\disk.pnsc.tns"));
    assert(pn_instance_path(path, "A:\\documents\\demo\\pn-main\\nest\\", PN_NAMED_VOLUME));
    assert(!strcmp(path, "A:\\documents\\demo\\main.pnsc.tns"));
    assert(!pn_instance_path(path, "A:\\documents\\demo\\nest\\", PN_NAMED_VOLUME));
    assert(!pn_instance_path(path, "A:\\documents\\pn-\\nest\\", PN_NAMED_VOLUME));
    assert(!pn_instance_path(path, "A:\\documents\\pn-main\\test\\", PN_NAMED_VOLUME));
    assert(pn_default_disk("DiSk.PNSC.TNS", pn_disk_stem("DiSk.PNSC.TNS")));
    assert(pn_disk_stem("A 2-b.test.pnsc.tns") == 10);
    assert(!pn_disk_stem("a..pnsc.tns"));
    assert(!pn_disk_stem("a\\b.pnsc.tns"));
    assert(!pn_disk_stem("1234567890123456789012345.pnsc.tns"));
    assert(pn_disk_stem("123456789012345678901234.pnsc.tns") == 24);
    struct pn_cx_binding layout = {.bytes = 152, .path = 24};
    uint8_t pages[152] = {0};
    uint8_t id[32] = {0};
    layout.initial[14] = pages[14] = id[14] = 2;
    id[15] = 32;
    id[17] = 64;
    id[21] = 88;
    id[23] = 2;
    id[24] = 1;
    uint8_t keep[152];
    memcpy(keep, pages, sizeof(pages));
    const char* launch = "A:\\documents\\demo\\launcher.tns";
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "../a.pnsc.tns") == -3);
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "sys.pncz.tns") == -3);
    assert(!memcmp(keep, pages, sizeof(pages)));
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "main.pnsc.tns") == 0);
    assert(!strcmp((char*)pages + 24, "A:\\documents\\demo\\main.pnsc.tns"));
    assert(pages[15] == 32 && pages[21] == 64 && pages[151] == 0);
    assert(pn_cx_bind_disk(pages, 152, &layout, id, launch) == -1);
    memcpy(pages, keep, sizeof(pages));
    assert(!pn_cx_bind_disk(pages, 152, &layout, id, launch));
    assert(!strcmp((char*)pages + 24, "A:\\documents\\demo\\disk.pnsc.tns"));
    return 0;
}

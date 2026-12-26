/* SPDX-License-Identifier: MIT */
#include "pn_cx_disk.h"
#include "pn_instance.h"
#include <assert.h>
#include <string.h>

int main(void) {
    char path[128];
    assert(pn_instance_path(path, "A:\\documents\\demo\\boot\\disk\\nest\\"));
    assert(!strcmp(path, "A:\\documents\\demo\\boot\\disk\\disk.pnvd.tns"));
    assert(pn_instance_path(path, "A:\\documents\\demo\\boot\\main\\nest\\"));
    assert(!strcmp(path, "A:\\documents\\demo\\boot\\main\\disk.pnvd.tns"));
    assert(!pn_instance_path(path, "A:\\documents\\demo\\nest\\"));
    assert(!pn_instance_path(path, "A:\\documents\\pn-\\nest\\"));
    assert(!pn_instance_path(path, "A:\\documents\\pn-main\\test\\"));
    assert(pn_disk_stem("DiSk") == 4);
    assert(pn_disk_stem("A 2-b.test") == 10);
    assert(!pn_disk_stem("a."));
    assert(!pn_disk_stem("a\\b"));
    assert(!pn_disk_stem("1234567890123456789012345"));
    assert(pn_disk_stem("123456789012345678901234") == 24);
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
    char queue[128];
    assert(pn_cx_disk_paths(path, queue, launch, "school-2"));
    assert(!strcmp(path, "A:\\documents\\demo\\boot\\school-2\\disk.pnvd.tns"));
    assert(!strcmp(queue, "A:\\documents\\demo\\boot\\school-2\\nest\\"));
    assert(pn_instance_path(path, queue));
    assert(!strcmp(path, "A:\\documents\\demo\\boot\\school-2\\disk.pnvd.tns"));
    assert(!pn_cx_disk_paths(path, queue, "A:\\documents\\..\\launcher.tns", "a"));
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "../a") == -3);
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "..") == -3);
    assert(!memcmp(keep, pages, sizeof(pages)));
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "main") == 0);
    assert(!strcmp((char*)pages + 24, "A:\\documents\\demo\\boot\\main\\disk.pnvd.tns"));
    assert(pages[15] == 32 && pages[21] == 64 && pages[151] == 0);
    assert(pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "disk") == -1);
    memcpy(pages, keep, sizeof(pages));
    assert(!pn_cx_bind_named_disk(pages, 152, &layout, id, launch, "disk"));
    assert(!strcmp((char*)pages + 24, "A:\\documents\\demo\\boot\\disk\\disk.pnvd.tns"));
    return 0;
}

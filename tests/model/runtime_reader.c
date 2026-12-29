/* SPDX-License-Identifier: MIT
 * Exercise the production reader with ordinary files and split output buffers. */
#include "boot_package.h"
#include "pn_unified.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned seeks;
static unsigned reads;
void* pn_fopen(const char* name, const char* mode) {
    return fopen(name, mode);
}
int pn_fclose(void* f) {
    return fclose(f);
}
int pn_fseek(void* f, long n, int origin) {
    seeks++;
    return fseek(f, n, origin);
}
uint32_t pn_fread(void* p, uint32_t a, uint32_t b, void* f) {
    reads++;
    return fread(p, a, b, f);
}
void* pn_malloc(uint32_t n) {
    return malloc(n);
}
void pn_free(void* p) {
    free(p);
}
void pn_image_progress(struct pn_disk_progress* ui, unsigned i, unsigned n) {
    (void)ui;
    (void)i;
    (void)n;
}
static uint8_t* chunk(void* data, unsigned off, unsigned* n) {
    unsigned room = 4096 - off % 4096;
    if (*n > room)
        *n = room;
    return (uint8_t*)data + off;
}
int main(int argc, char** argv) {
    if (argc != 4 || strlen(argv[3]) >= 128)
        return 2;
    struct pn_disk_progress ui = {0};
    ui.product = atoi(argv[1]);
    ui.cx = ui.product == 15 || ui.product == 16;
    strcpy(ui.payload, argv[3]);
    struct pn_os_catalog catalog;
    struct pn_os_info info;
    if (!pn_catalog_read(&catalog, argv[2], &ui))
        return 3;
    fprintf(stderr, "catalog %u seeks %u reads %u\n", catalog.count, seeks, reads);
    if (!pn_catalog_probe(&catalog, argv[3], &info))
        return 4;
    unsigned n = pn_boot_length(&ui);
    if (!n)
        return 5;
    uint8_t *out = malloc(n), *scratch = malloc(65536);
    int result = 6;
    if (out && scratch && !pn_check_boot(&ui, argv[3], scratch) &&
        !pn_read_boot_scatter(&ui, out, chunk, n) && fwrite(out, 1, n, stdout) == n)
        result = 0;
    free(scratch);
    free(out);
    return result;
}

/* SPDX-License-Identifier: MIT
 * Both guest panels read the same resident snapshot on open. Keep the native
 * Status strings, controls and ownership. No I/O or space probing from UI.
 */
#include "../stock_container/pn_storage_info.h"

#define PN_STORAGE_CODE __attribute__((section(".storage.code"), noinline))

struct pnui_disk_text {
    const uint16_t *os, *disk, *sparse, *limit, *used, *free, *host;
};

/* Same order as PNUI->text. '%' is one number with its unit. Translators can
 * place the value either before or after the label without a printf runtime. */
static const struct pnui_disk_text pnui_labels[] = {
    {u"Host OS", u"Host Disk Size", u"Sparse", u"% Max", u"% Used", u"% free", u"Host: %"},
    {u"Værts-OS", u"Værtsdisk", u"Dynamisk", u"maks. %", u"% brugt", u"% ledig", u"Vært: %"},
    {u"Host-OS", u"Host-Speicher", u"Dynamisch", u"max. %", u"% belegt", u"% frei", u"Host: %"},
    {u"SO anfitrión", u"Disco anfitrión", u"Dinámico", u"máx. %", u"% en uso", u"% libres",
     u"Anfitrión: %"},
    {u"Isäntä-OS", u"Isäntälevy", u"Dynaaminen", u"enint. %", u"% käytetty", u"% vapaana",
     u"Isäntä: %"},
    {u"OS hôte", u"Disque hôte", u"Dynamique", u"% max.", u"% utilisés", u"% libres", u"Hôte : %"},
    {u"SO host", u"Disco host", u"Dinamico", u"max %", u"% usati", u"% liberi", u"Host: %"},
    {u"Host-OS", u"Hostschijf", u"Dynamisch", u"max. %", u"% gebruikt", u"% vrij", u"Host: %"},
    {u"Verts-OS", u"Vertsdisk", u"Dynamisk", u"maks %", u"% brukt", u"% ledig", u"Vert: %"},
    {u"SO anfitrião", u"Disco anfitrião", u"Dinâmico", u"máx. %", u"% usados", u"% livres",
     u"Anfitrião: %"},
    {u"Värd-OS", u"Värddisk", u"Dynamisk", u"max %", u"% använt", u"% ledigt", u"Värd: %"},
    {u"宿主系统", u"宿主磁盘容量", u"稀疏", u"上限 %", u"已用 %", u"剩余 %", u"宿主剩余 %"},
    {u"宿主系統", u"宿主磁碟容量", u"稀疏", u"上限 %", u"已用 %", u"剩餘 %", u"宿主剩餘 %"},
};
_Static_assert(sizeof(pnui_labels) / sizeof(*pnui_labels) ==
                   sizeof(PNUI->text) / sizeof(*PNUI->text),
               "storage translations must cover all native UI languages");

static PN_STORAGE_CODE const struct pnui_disk_text* pnui_disk_labels(const struct pnui_text* t) {
    for (unsigned i = 1; i < sizeof(pnui_labels) / sizeof(*pnui_labels); ++i)
        if (PNUI->text + i == t)
            return pnui_labels + i;
    return pnui_labels;
}

/* Unsigned bytes -> 0..4096 MiB, rounded to hundredths. No floating point,
 * division support library, or distinction between special disk presets. */
static PN_STORAGE_CODE uint16_t* pnui_bytes(uint16_t* w, uint32_t bytes) {
    unsigned whole = bytes >> 20;
    unsigned part = ((bytes & 0xfffffu) * 100u + 0x80000u) >> 20;
    if (part == 100) {
        ++whole;
        part = 0;
    }
    static const uint16_t scale[] = {1000, 100, 10, 1, 10, 1};
    uint16_t* first = w;
    for (unsigned i = 0; i < (part ? 6u : 4u); ++i) {
        if (i == 4) {
            *w++ = '.';
            whole = part;
        }
        unsigned digit = 0;
        while (whole >= scale[i]) {
            whole -= scale[i];
            ++digit;
        }
        if (digit || w != first || i == 3)
            *w++ = '0' + digit;
    }
    for (const uint16_t* s = PNUI_STRING(PNUI->unit); *s;)
        *w++ = *s++;
    return w;
}

/* At most two sizes (11 UTF-16 units each), one qualifier and a label.
 * The native Status page gives each of its two formatted lines 128 units. */
static PN_STORAGE_CODE void pnui_detail(uint16_t out[48], uint32_t primary, const uint16_t* kind,
                                        const uint16_t* format, uint32_t detail) {
    uint16_t* w = primary ? pnui_bytes(out, primary) : out;
    *w++ = ' ';
    *w++ = '(';
    if (kind) {
        while (*kind)
            *w++ = *kind++;
        *w++ = ',';
        *w++ = ' ';
    }
    for (; *format; ++format) {
        if (*format == '%')
            w = pnui_bytes(w, detail);
        else
            *w++ = *format;
    }
    *w++ = ')';
    *w = 0;
}

static PN_STORAGE_CODE void pnui_disk_rows(const struct pnui_disk_text* t, unsigned sectors,
                                           uint16_t out[2][48], const uint16_t** values) {
    const volatile struct pn_storage_info* info = PN_STORAGE_INFO;
    uint32_t physical = info->physical_bytes, total = info->host_total_bytes;
    uint32_t free = info->host_free_bytes;
    if (info->sparse && physical && sectors && sectors < (1u << 21)) {
        pnui_detail(out[0], physical, t->sparse, t->limit, sectors << 11);
        values[0] = out[0];
    }
    if (total && free <= total) {
        pnui_detail(out[1], total, NULL, t->free, free);
        values[1] = out[1];
    }
}

__attribute__((used)) static PN_STORAGE_CODE void pnui_status(uint16_t* row, unsigned available) {
    const volatile struct pn_storage_info* info = PN_STORAGE_INFO;
    const struct pnui_disk_text* t = pnui_disk_labels(localized());
    uint16_t tail[48];
    if (available) {
        uint32_t total = info->host_total_bytes, free = info->host_free_bytes;
        if (!total || free > total)
            return;
        pnui_detail(tail, 0, NULL, t->host, free);
    } else {
        uint32_t physical = info->physical_bytes;
        if (!info->sparse || !physical)
            return;
        pnui_detail(tail, 0, t->sparse, t->used, physical);
    }
    unsigned n = 0, len = 0;
    while (n < 128 && row[n])
        ++n;
    while (tail[len])
        ++len;
    if (n + len < 128)
        for (unsigned i = 0; i <= len; ++i)
            row[n + i] = tail[i];
}

/* Replace only MOV r1,r5 / MOV r1,r4 directly before the two native row
 * setters. r0 is their widget. r4/r5 still belong to the native destructor. */
__asm__(".pushsection .storage.hooks,\"ax\",%progbits\n"
        ".arm\n"
        ".global pnui_capacity, pnui_available\n"
        "pnui_capacity: push {r0,lr}\n"
        "mov r0,r5\n"
        "mov r1,#0\n"
        "bl pnui_status\n"
        "mov r1,r5\n"
        "pop {r0,pc}\n"
        "pnui_available: push {r0,lr}\n"
        "mov r0,r4\n"
        "mov r1,#1\n"
        "bl pnui_status\n"
        "mov r1,r4\n"
        "pop {r0,pc}\n"
        ".popsection\n");

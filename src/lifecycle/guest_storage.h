/* SPDX-License-Identifier: MIT
 * Keep each line in its own native Status widget. Existing scroll, layout,
 * string ownership and the guest's first two storage values are unchanged.
 */
#include "../stock_container/pn_storage_info.h"

#define PN_STORAGE_CODE __attribute__((section(".storage.code"), noinline))

struct pnui_disk_text {
    const uint16_t *os, *sparse, *guest_free, *sparse_free, *host_free;
};

/* Same order as the guest's locale table. */
static const struct pnui_disk_text pnui_labels[] = {
    {u"Host OS", u"Sparse", u"Storage Available", u"Sparse Disk Available", u"Host Disk Available"},
    {u"Værts-OS", u"Dynamisk", u"Ledig plads", u"Ledig på dynamisk disk", u"Ledig på værtsdisk"},
    {u"Host-OS", u"Dynamisch", u"Speicher frei", u"Dynamischer Speicher frei",
     u"Host-Speicher frei"},
    {u"SO anfitrión", u"Dinámico", u"Espacio libre", u"Libre en disco dinámico",
     u"Libre en anfitrión"},
    {u"Isäntä-OS", u"Dynaaminen", u"Vapaata tilaa", u"Dynaamisella vapaana", u"Isännällä vapaana"},
    {u"OS hôte", u"Dynamique", u"Espace libre", u"Disque dynamique libre", u"Disque hôte libre"},
    {u"SO host", u"Dinamico", u"Spazio libero", u"Disco dinamico libero", u"Disco host libero"},
    {u"Host-OS", u"Dynamisch", u"Vrije ruimte", u"Vrij op dynamische schijf",
     u"Vrij op hostschijf"},
    {u"Verts-OS", u"Dynamisk", u"Ledig plass", u"Ledig på dynamisk disk", u"Ledig på vertsdisken"},
    {u"SO anfitrião", u"Dinâmico", u"Espaço livre", u"Livre no disco dinâmico",
     u"Livre no anfitrião"},
    {u"Värd-OS", u"Dynamisk", u"Ledigt utrymme", u"Ledigt på dynamisk disk",
     u"Ledigt på värddisken"},
    {u"宿主系统", u"稀疏", u"可用存储空间", u"稀疏盘可用空间", u"宿主磁盘可用空间"},
    {u"宿主系統", u"稀疏", u"可用儲存空間", u"稀疏磁碟可用空間", u"宿主磁碟可用空間"},
};
_Static_assert(sizeof(pnui_labels) / sizeof(*pnui_labels) ==
                   sizeof(PNUI->text) / sizeof(*PNUI->text),
               "storage translations must cover all native UI languages");

/* Bound once from the selected guest's native Status code. */
extern const struct pnui_storage_ops {
    unsigned (*free_bytes)(void);
    void* (*new_row)(void*);
    void (*set_row)(void*, const uint16_t*);
} pnui_storage_ops;

static PN_STORAGE_CODE const struct pnui_disk_text* pnui_disk_labels(const struct pnui_text* t) {
    for (unsigned i = 1; i < sizeof(pnui_labels) / sizeof(*pnui_labels); ++i)
        if (PNUI->text + i == t)
            return pnui_labels + i;
    return pnui_labels;
}

static PN_STORAGE_CODE uint16_t* pnui_append(uint16_t* w, const uint16_t* s) {
    while (*s)
        *w++ = *s++;
    return w;
}

/* The guest calls 1048576 bytes MB. About uses MiB. */
static PN_STORAGE_CODE void pnui_bytes(uint16_t* w, uint32_t bytes, const uint16_t* unit) {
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
    *pnui_append(w, unit) = 0;
}

__attribute__((used)) static PN_STORAGE_CODE void pnui_qualify(uint16_t* row) {
    if (!PN_STORAGE_INFO->sparse)
        return;
    const uint16_t* kind = pnui_disk_labels(localized())->sparse;
    unsigned n = 0, len = 0;
    while (n < 128 && row[n])
        ++n;
    while (kind[len])
        ++len;
    if (n + len + 3 >= 128)
        return;
    uint16_t* w = row + n;
    *w++ = ' ';
    *w++ = '(';
    w = pnui_append(w, kind);
    *w++ = ')';
    *w = 0;
}

/* Both panels compare raw byte counts, independently of the extra margin
 * reserved by file-transfer admission. Never infer free space from PNVD size. */
static PN_STORAGE_CODE const uint16_t* pnui_host(uint16_t* host, unsigned guest,
                                                 const uint16_t* available, const uint16_t* unit) {
    uint32_t total = PN_STORAGE_INFO->host_total_bytes, free = PN_STORAGE_INFO->host_free_bytes;
    if (!total || free > total) {
        host[0] = 0x2014;
        host[1] = 0;
        return host;
    }
    pnui_bytes(host, free, unit);
    return free < guest ? host : available;
}

static PN_STORAGE_CODE void pnui_disk_rows(unsigned sectors, uint16_t out[3][32],
                                           const uint16_t** values) {
    const uint16_t* unit = PNUI_STRING(PNUI->unit);
    if (sectors && sectors < (1u << 21)) {
        pnui_bytes(out[0], sectors << 11, unit);
        pnui_qualify(out[0]);
        values[0] = out[0];
    }
    unsigned guest = pnui_storage_ops.free_bytes();
    pnui_bytes(out[1], guest, unit);
    values[1] = out[1];
    values[2] = pnui_host(out[2], guest, out[1], unit);
    values[3] = out[2];
}

/* Both native views use flowing text, including the locale's punctuation. */
static PN_STORAGE_CODE const uint16_t* pnui_separator(const struct pnui_text* lang) {
    if (lang->locale[0] == 'z' && lang->locale[1] == 'h')
        return u"： ";
    if (lang->locale[0] == 'f' && lang->locale[1] == 'r')
        return u"\u00a0: ";
    return u": ";
}

static PN_STORAGE_CODE void pnui_row(void* parent, const uint16_t* key, const uint16_t* value,
                                     const uint16_t* separator) {
    void* row = pnui_storage_ops.new_row(parent);
    if (!row)
        return;
    uint16_t text[64];
    uint16_t* w = pnui_append(text, key);
    w = pnui_append(w, separator);
    *pnui_append(w, value) = 0;
    pnui_storage_ops.set_row(row, text);
}

__attribute__((used)) static PN_STORAGE_CODE void pnui_available(void* row, const uint16_t* label,
                                                                 void* parent, unsigned guest,
                                                                 const uint16_t* number) {
    pnui_storage_ops.set_row(row, label);
    const struct pnui_text* lang = localized();
    const struct pnui_disk_text* t = pnui_disk_labels(lang);
    /* The stock formatter leaves the number alone in r7. The original row
     * template supplies its unit. Match the native precision exactly when
     * the virtual volume limits growth, but compare the unrounded bytes. */
    uint16_t host[16], available[16];
    const uint16_t* unit = lang->locale[0] == 'f' && lang->locale[1] == 'r' ? u"\u00a0Mo" : u" MB";
    unsigned i = 0;
    while (number && i < 12 && number[i]) {
        available[i] = number[i];
        ++i;
    }
    if (!i || i == 12)
        pnui_bytes(available, guest, unit);
    else
        *pnui_append(available + i, unit) = 0;
    const uint16_t* effective = pnui_host(host, guest, available, unit);
    const uint16_t* separator = pnui_separator(lang);
    if (PN_STORAGE_INFO->sparse)
        pnui_row(parent, t->sparse_free, effective, separator);
    pnui_row(parent, t->host_free, host, separator);
}

/* The native formatter keeps its parent in r8
 * and the two owned labels in r5/r4. Its stack frame has two padding words
 * beyond the single outgoing stack argument. Keep the original free count in
 * one of them, so opening Status never asks the filesystem a second time. */
__asm__(".pushsection .storage.hooks,\"ax\",%progbits\n"
        ".arm\n"
        ".global pnui_capacity, pnui_more, pnui_capture\n"
        "pnui_capacity: push {r0,lr}\n"
        "mov r0,r5\n"
        "bl pnui_qualify\n"
        "mov r1,r5\n"
        "pop {r0,pc}\n"
        "pnui_more: mov r2,r8\n"
        "ldr r3,[sp,#4]\n"
        "push {r7,lr}\n"
        "bl pnui_available\n"
        "pop {r7,pc}\n"
        "pnui_capture: mov r4,r0\n"
        "str r0,[sp,#4]\n"
        "bx lr\n"
        ".popsection\n");

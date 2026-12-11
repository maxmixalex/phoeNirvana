/* Legacy r914 PRG entry, separate from the existing 1,431-byte admission. */
#include <stdint.h>
#include "r914_heap_ladder.h"
#ifndef PN_HEAP_LIMIT
#define PN_HEAP_LIMIT 65536
#endif
#if PN_HEAP_LIMIT != 65536 && PN_HEAP_LIMIT != 131072 && PN_HEAP_LIMIT != 262144 && PN_HEAP_LIMIT != 524288
#error "Select one explicit bounded size tier"
#endif
extern int pn_control_irqs(int);
extern void pn_show_dialog(int, const void *, const void *, const char **);

static char *field(char *p, const char *label, uint32_t value) {
    static const char digits[] = "0123456789abcdef";
    while (*label) *p++ = *label++;
    for (unsigned i = 0; i < 8; ++i) *p++ = digits[(value >> (28-4*i)) & 15];
    return p;
}
static void utf16(uint16_t *out, const char *in) {
    while (*in) *out++ = (unsigned char)*in++;
    *out = 0;
}
int pn_main(int argc, char **argv) {
    (void)argc; (void)argv;
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    /* Same public OS signature guard as the frozen read-only CX PRG. */
    if ((cpsr & 31) != 19 || *(volatile uint32_t *)0x10000020u != 0x102f0a10u)
        return 10;
    struct pn_heap_result r;
    int status = pn_heap_ladder(PN_HEAP_LIMIT, &r);
    /* All successful allocations were freed before the UI service is called. */
    char body[128], *p = body;
    p = field(p, "Limit=", r.limit); p = field(p, " OK=", r.completed);
    p = field(p, "\nNULL=", r.null_bytes); p = field(p, " A4=", r.alignment4_only);
    p = field(p, "\nStatus=", (uint32_t)status);
    const char *tail = "; close to return.";
    while (*tail) *p++ = *tail++;
    *p = 0;
    uint16_t title[24], message[128];
    const char *dialog[] = {"DLG", 0};
    utf16(title, "CX heap ladder"); utf16(message, body);
    int mask = pn_control_irqs(0);
    pn_show_dialog(0, title, message, dialog);
    pn_control_irqs(mask);
    return status;
}

/* Public r914 SDK ABI probe. Ordinary PRG entry only; never changes files. */
#include <stdint.h>

typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *, const char *);
extern uint32_t pn_fread(void *, uint32_t, uint32_t, PN_FILE *);
extern int pn_fclose(PN_FILE *);
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);
extern int pn_ferror(PN_FILE *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int, const void *, const void *, const char **);

static void utf16(uint16_t *out, const char *in, unsigned cap) {
    unsigned i = 0;
    while (in[i] && i+1 < cap) { out[i] = (unsigned char)in[i]; ++i; }
    out[i] = 0;
}
static void show(const char *body) {
    uint16_t title[24], message[100];
    const char *dialog[] = {"DLG", 0};
    utf16(title, "CX read-only SDK", 24);
    utf16(message, body, 100);
    int mask = pn_control_irqs(0);
    pn_show_dialog(0, title, message, dialog);
    pn_control_irqs(mask);
}
static void hex(char *out, uint32_t value) {
    static const char digits[] = "0123456789abcdef";
    for (unsigned i=0; i<8; ++i) out[i] = digits[(value>>(28-4*i))&15];
}

int pn_main(int argc, char **argv) {
    /* Temporary stack observation, not a persistent or global result. */
    volatile uint32_t cx64_probe_report[9];
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    /* Do not call the SVC dispatcher from an unsupported context or OS. */
    if ((cpsr&31) != 19 || *(volatile uint32_t *)0x10000020u != 0x102f0a10u)
        return 1;
    for (unsigned i=0; i<9; ++i) cx64_probe_report[i] = 0;
    cx64_probe_report[0] = 1;
    if (argc < 1 || !argv || !argv[0]) return 2;
    unsigned length = 0;
    while (length < 256 && argv[0][length]) ++length;
    if (!length || length == 256 || argv[0][0] != '/') return 3;
    uint8_t *buffer = pn_malloc(256);
    if (!buffer) { cx64_probe_report[8] = 4; show("Allocation failed; no files changed."); return 4; }
    cx64_probe_report[1] = 1;
    for (unsigned i=0; i<256; ++i) buffer[i] = (uint8_t)(i^0xa5);
    for (unsigned i=0; i<256; ++i) {
        if (buffer[i] != (uint8_t)(i^0xa5)) {
            pn_free(buffer); cx64_probe_report[8] = 5; return 5;
        }
    }
    PN_FILE *file = pn_fopen(argv[0], "rb");
    if (!file) { pn_free(buffer); cx64_probe_report[8] = 6; show("Read-only self-open failed."); return 6; }
    cx64_probe_report[1] = 2;
    uint32_t count=0, hash=2166136261u, status=0, calls=0;
    /* At most 64 KiB plus one EOF read. A wrong/larger file fails closed. */
    for (; calls<257; ) {
        uint32_t n = pn_fread(buffer, 1, 256, file);
        ++calls;
        if (n > 256 || count > 65536u-n) { status=7; break; }
        if (!n) { cx64_probe_report[5] = 1; break; }
        if (!count && (n<4 || buffer[0]!='P' || buffer[1]!='R' || buffer[2]!='G' || buffer[3])) {
            status=8; break;
        }
        for (unsigned i=0; i<n; ++i) hash=(hash^buffer[i])*16777619u;
        count += n;
    }
    uint32_t error = (uint32_t)pn_ferror(file);
    uint32_t closed = (uint32_t)pn_fclose(file);
    pn_free(buffer);
    if (!status && (!cx64_probe_report[5] || !count || error || closed)) status=9;
    cx64_probe_report[1]=3; cx64_probe_report[2]=count; cx64_probe_report[3]=hash;
    cx64_probe_report[4]=calls; cx64_probe_report[6]=error;
    cx64_probe_report[7]=closed; cx64_probe_report[8]=status;
    char message[] = "Read-only self-file complete.\nBytes=00000000 FNV=00000000\nClose this dialog to return.";
    hex(message+36, count); hex(message+49, hash);
    show(status ? "Read-only SDK check failed; no files changed." : message);
    return (int)status;
}

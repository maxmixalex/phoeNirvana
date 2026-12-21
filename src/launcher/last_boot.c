/* SPDX-License-Identifier: MIT
 * Stock CM-C CAS 3.1.0.392 only. Read the previous boot marker once.
 * No flash or file access. No changes to the retained record or controller.
 */
#include "pn_stage_record.h"
#include "pn_stage_build.h"
#include "pn_sram_layout.h"
#define STATUS_ADDRESS PN_STAGE_RECORD_ADDRESS

extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void *,const void *,const char **);

static int retained_mapping_ok(void) {
    uint32_t control, ttbr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(control));
    if (!(control & 1u)) return 1;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(ttbr));
    ttbr &= 0xffffc000u;
    if (ttbr < 0x10000000u || ttbr > 0x12000000u - 16384u) return 0;
    const volatile uint32_t *l1 = (const volatile uint32_t *)ttbr;
    uint32_t own = l1[ttbr >> 20];
    if ((own & 3u) != 2u || (own & 0xfff00000u) != (ttbr & 0xfff00000u)) return 0;
    uint32_t d = l1[STATUS_ADDRESS >> 20];
    if ((d & 3u) == 2u)
        return (d & 0xfff00008u) == (STATUS_ADDRESS & 0xfff00000u);
    if ((d & 3u) != 1u) return 0;
    uint32_t l2 = d & 0xfffffc00u;
    if (!((l2 >= 0x10000000u && l2 <= 0x12000000u - 1024u) ||
          (l2 >= PN_SRAM_WORK_BASE && l2 <= PN_SRAM_WORK_END - 1024u))) return 0;
    own = l1[l2 >> 20];
    if ((own & 3u) != 2u || (own & 0xfff00000u) != (l2 & 0xfff00000u)) return 0;
    uint32_t p = ((const volatile uint32_t *)l2)[(STATUS_ADDRESS >> 12) & 255u];
    return (p & 0xfffff00bu) == ((STATUS_ADDRESS & 0xfffff000u) | 2u);
}

static uint16_t *puthex(uint16_t *p, uint32_t value) {
    for (unsigned shift=32; shift; shift-=4)
        *p++="0123456789ABCDEF"[(value>>(shift-4))&15u];
    return p;
}
static uint16_t *line(uint16_t *p, char label, uint32_t a, uint32_t b) {
    *p++=label; *p++=' '; p=puthex(p,a); *p++=' '; p=puthex(p,b);
    *p++='\n'; return p;
}
int pn_main(int argc, char **argv) {
    (void)argc; (void)argv;
    uint16_t title[24]=u"phoeNirvana", body[128]=u"No saved record.";
    const char *dialog[]={"DLG",0};
    uint32_t status;
    __asm__ volatile("mrs %0,cpsr":"=r"(status));
    if (*(const volatile uint32_t *)0x10000020u!=0x102dc6b0u ||
        (status&31u)==16u || !retained_mapping_ok()) return 1;

    struct pn_stage_record r;
    for (unsigned i=0; i<PN_STAGE_WORDS; i++)
        r.word[i]=((const volatile uint32_t *)STATUS_ADDRESS)[i];
    if (pn_stage_record_valid(&r)) {
        const uint32_t *w=r.word;
        uint16_t *p=body;
        *p++='S'; *p++='0'+w[6]/10; *p++='0'+w[6]%10;
        *p++=' '; *p++='E'; p=puthex(p,w[7]); *p++='\n';
        p=line(p,'D',w[11],w[12]);
        p=line(p,'T',w[4],w[5]);
        p=line(p,'A',w[8],w[9]);
        p=line(p,'B',w[10],w[13]);
        p[-1]=0;
    }
    pn_control_irqs(0);
    pn_show_dialog(0,title,body,dialog);
    pn_control_irqs((int)(status&0xc0u));
    return 0;
}

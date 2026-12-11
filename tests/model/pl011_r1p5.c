/* SPDX-License-Identifier: GPL-2.0-or-later
 * Pure host data-structure test. Independent DDI0183G r1p5 expectations.
 * No emulator, MMIO, socket, device or target code is used.
 */
#include <stdio.h>
#ifndef FIFO_HEADER
#define FIFO_HEADER "pn_pl011_fifo.h"
#endif
#include FIFO_HEADER
#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return 1; \
} } while (0)

int main(void) {
    /* DDI0183G Table3-13: fractions of r1p5's 32 entries.
     * These expected values do not call the implementation's threshold helper. */
    static const unsigned expected_rx_entries[5] = {4,8,16,24,28};
    pn_pl011_fifo s;
    pn_pl011_fifo_reset(&s);
    CHECK(s.ifls==0x12 && s.lcrh==0 && pn_pl011_flags(&s)==0x90);
    CHECK(pn_pl011_capacity(&s)==1 && pn_pl011_rx_trigger(&s)==1);
    CHECK(pn_pl011_set_lcrh(&s,0x70));
    printf("FIFO capacity=%u; levels=%u,%u,%u,%u,%u\n",
           pn_pl011_capacity(&s),pn_pl011_threshold(0),pn_pl011_threshold(1),
           pn_pl011_threshold(2),pn_pl011_threshold(3),pn_pl011_threshold(4));
    CHECK(pn_pl011_capacity(&s)==32);
    CHECK(pn_pl011_rx_trigger(&s)==16);
    for(unsigned rx=0;rx<5;rx++) for(unsigned tx=0;tx<5;tx++) {
        pn_pl011_fifo_reset(&s);
        CHECK(pn_pl011_set_lcrh(&s,0x70));
        CHECK(pn_pl011_set_ifls(&s,(rx<<3)|tx));
        CHECK(pn_pl011_threshold(rx)==expected_rx_entries[rx]);
        CHECK(pn_pl011_rx_trigger(&s)==expected_rx_entries[rx]);
        for(unsigned count=1;count<=32;count++) {
            CHECK(pn_pl011_push(&s,(uint8_t)(count-1)));
            CHECK(s.count==count);
            CHECK(s.rx_pending==(count>=expected_rx_entries[rx]));
            CHECK(pn_pl011_flags(&s)==(count==32?0xc0:0x80));
        }
        CHECK(!pn_pl011_push(&s,99));
        CHECK(!pn_pl011_set_ifls(&s,0) && !pn_pl011_set_lcrh(&s,0));
        for(unsigned read=0;read<32;read++) {
            uint8_t byte=255;
            CHECK(pn_pl011_pop(&s,&byte) && byte==read);
            CHECK(s.count==31-read);
            CHECK(s.rx_pending==(31-read>=expected_rx_entries[rx]));
        }
        CHECK(pn_pl011_flags(&s)==0x90);
    }
    pn_pl011_fifo_reset(&s);
    for(unsigned v=0;v<256;v++) {
        unsigned old=s.ifls;
        bool valid=(v<64 && (v&7)<=4 && (v>>3)<=4);
        CHECK(pn_pl011_set_ifls(&s,v)==valid);
        CHECK(s.ifls==(valid?v:old));
    }
    pn_pl011_fifo_reset(&s);
    CHECK(pn_pl011_push(&s,42) && s.rx_pending);
    CHECK(!pn_pl011_push(&s,43));
    uint8_t byte=0;
    CHECK(pn_pl011_pop(&s,&byte) && byte==42 && !s.rx_pending);
    CHECK(pn_pl011_set_lcrh(&s,0x70) && pn_pl011_set_ifls(&s,0));
    for(unsigned n=0;n<4;n++) CHECK(pn_pl011_push(&s,(uint8_t)n));
    CHECK(s.rx_pending);
    s.rx_pending=false; /* Emulates only the helper latch after ICR clear. */
    CHECK(pn_pl011_push(&s,4) && !s.rx_pending);
    CHECK(pn_pl011_pop(&s,&byte) && pn_pl011_pop(&s,&byte));
    CHECK(pn_pl011_push(&s,5) && s.rx_pending);
    while(pn_pl011_pop(&s,&byte)) {}
    /* Keep queued data while moving head through multiple complete turns. */
    for(unsigned n=0;n<19;n++) CHECK(pn_pl011_push(&s,(uint8_t)n));
    for(unsigned n=0;n<256;n++) {
        CHECK(pn_pl011_pop(&s,&byte) && byte==(uint8_t)n);
        CHECK(pn_pl011_push(&s,(uint8_t)(n+19)));
        CHECK(s.count==19);
    }
    for(unsigned n=256;n<275;n++) CHECK(pn_pl011_pop(&s,&byte) && byte==(uint8_t)n);
    CHECK(!pn_pl011_pop(&s,&byte) && pn_pl011_flags(&s)==0x90);
    puts("PASS r1p5 pure helper: independent 32-byte/4,8,16,24,28 expectations; 25 IFLS selections; ordering, crossing and wrapping; 256 IFLS values; one-byte mode");
    return 0;
}

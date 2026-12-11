/* SPDX-License-Identifier: GPL-2.0-or-later
 * PL011 r1p5 RX FIFO/IFLS subset: ARM DDI0183G 1.2, 2.2.5, 3.3.9.
 * Revision 3 (PeriphID2=0x34) has 32 locations. Error bits unmodeled.
 * Host model only. No baud timing, timeout, DMA, modem or error simulation.
 */
#ifndef PN_PL011_FIFO_H
#define PN_PL011_FIFO_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef struct {
    uint8_t ifls, lcrh, data[32], head, count;
    bool rx_pending;
} pn_pl011_fifo;
static inline void pn_pl011_fifo_reset(pn_pl011_fifo *s) {
    memset(s, 0, sizeof(*s)); s->ifls=0x12;
}
static inline unsigned pn_pl011_threshold(unsigned select) {
    static const unsigned levels[5]={4,8,16,24,28};
    return select<5 ? levels[select] : 0;
}
static inline unsigned pn_pl011_rx_trigger(const pn_pl011_fifo *s) {
    return (s->lcrh&0x10) ? pn_pl011_threshold((s->ifls>>3)&7) : 1;
}
static inline unsigned pn_pl011_capacity(const pn_pl011_fifo *s) {
    return (s->lcrh&0x10) ? 32 : 1;
}
static inline bool pn_pl011_set_ifls(pn_pl011_fifo *s, uint32_t v) {
    /* Reserved bits/encodings and dynamic threshold changes with queued RX
     * are outside this subset: do not silently invent their behavior. */
    if ((v&~0x3fu) || (v&7)>4 || ((v>>3)&7)>4 || s->count) return false;
    s->ifls=(uint8_t)v; return true;
}
static inline bool pn_pl011_set_lcrh(pn_pl011_fifo *s, uint32_t v) {
    /* Only word length and FIFO-enable supported; parity/break/stop modes
     * and FIFO mode changes while occupied explicitly remain unsupported. */
    if ((v&~0x70u) || s->count) return false;
    s->lcrh=(uint8_t)v; return true;
}
static inline bool pn_pl011_push(pn_pl011_fifo *s, uint8_t byte) {
    if (s->count>=pn_pl011_capacity(s)) return false;
    unsigned old=s->count;
    s->data[(s->head+s->count)&31]=byte; s->count++;
    unsigned threshold=pn_pl011_rx_trigger(s);
    if (old<threshold && s->count>=threshold) s->rx_pending=true;
    return true;
}
static inline bool pn_pl011_pop(pn_pl011_fifo *s, uint8_t *byte) {
    if (!s->count) return false;
    *byte=s->data[s->head]; s->head=(s->head+1)&31; s->count--;
    if (s->count<pn_pl011_rx_trigger(s)) s->rx_pending=false;
    return true;
}
static inline uint32_t pn_pl011_flags(const pn_pl011_fifo *s) {
    /* TX completes synchronously in inherited model: TXFE=1, BUSY/TXFF=0. */
    return 0x80 | (!s->count?0x10:0) |
           (s->count==pn_pl011_capacity(s)?0x40:0);
}
#endif

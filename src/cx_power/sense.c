/* SPDX-License-Identifier: MIT */
#include "cx_power.h"

extern unsigned hwtype(void), subtype(void), available(unsigned);
extern void* open_file(const char*, const char*);
extern unsigned write_file(const void*, unsigned, unsigned, void*);
extern int close_file(void*);
extern volatile int* error_number(void);
extern unsigned interrupts(unsigned);
extern void dialog(unsigned, const void*, const void*, const char**);

struct report {
    char text[1536];
    unsigned n;
};
static void put(struct report* r, unsigned ch) {
    if (r->n < sizeof(r->text))
        r->text[r->n++] = (char)ch;
}
static void label(struct report* r, const char* s) {
    while (*s)
        put(r, *s++);
}
static void value(struct report* r, int32_t n) {
    char d[10];
    unsigned i = 0, v = (unsigned)n;
    put(r, ' ');
    if (n < 0) {
        put(r, '-');
        v = 0u - v;
    }
    do {
        unsigned q = (unsigned)(((uint64_t)v * 0xcccccccdu) >> 35);
        d[i++] = (char)('0' + v - 10 * q);
        v = q;
    } while (v);
    while (i)
        put(r, d[--i]);
}
static void render(struct report* r, unsigned flags, const struct cx_power* p,
                   const struct cx_panel* l) {
    r->n = 0;
    label(r, "phoeNirvana CX sensors 1\nOS");
    value(r, *(volatile const uint32_t*)0x10000020u);
    if (flags & CX_STOCK_POWER) {
        label(r, "\nFeatures");
        value(r, p->features);
        label(r, "\nADC nominal reference");
        value(r, p->adc.nominal);
        value(r, p->adc.reference);
        for (unsigned i = 0; i < CX_ADC_COUNT; i++) {
            label(r, "\nADC");
            value(r, i);
            value(r, p->adc.gain[i]);
            value(r, p->adc.mv[i][0]);
            value(r, p->adc.mv[i][1]);
        }
        label(r, "\nBattMon ready low count held");
        value(r, p->battery.ready);
        value(r, p->battery.low_flag);
        value(r, p->battery.low_count);
        value(r, p->battery.held_mv);
        for (unsigned i = 0; i < CX_FILTERS; i++) {
            const struct cx_filter* f = p->battery.filter + i;
            label(r, "\nFilter");
            value(r, i);
            value(r, f->filtered);
            value(r, f->instant);
            value(r, f->previous);
            value(r, f->count);
            value(r, f->level);
        }
        label(r, "\nCharge mode source flags");
        value(r, p->mode);
        value(r, p->source);
        value(r, p->power_flags);
        if (p->features & 0x80) {
            label(r, "\nGPIO5 dir out in mask56");
            value(r, p->gpio5_dir);
            value(r, p->gpio5_out);
            value(r, p->gpio5_in);
        }
    }
    if (flags & CX_STOCK_PANEL) {
        label(r, "\nLCD kind duty midpoint step");
        value(r, l->kind);
        value(r, l->duty);
        value(r, l->midpoint);
        value(r, l->step);
        for (unsigned i = 0; i < 2; i++) {
            label(r, "\nProfile");
            value(r, i);
            for (unsigned j = 0; j < 4; j++)
                value(r, l->parameters[i][j]);
        }
    }
    label(r, "\nEnd\n");
}
static int show(int rc, const char* s) {
    if (available(14) && available(30)) {
        const char* opts[] = {"DLG", 0};
        uint16_t b[92];
        unsigned i = 0;
        while (*s && i < 91)
            b[i++] = (uint8_t)*s++;
        b[i] = 0;
        unsigned saved = interrupts(0);
        dialog(0, u"CX sensors", b, opts);
        interrupts(saved);
    }
    return rc;
}
static int save(const char* src, const struct report* r) {
    static const char text[] = "Saved read01.tns beside sense.";
    char path[256], msg[sizeof text];
    for (unsigned i = 0; i < sizeof text; i++)
        msg[i] = text[i];
    unsigned offset = 0;
    for (unsigned i = 0; src[i]; i++) {
        if (i >= sizeof(path) - sizeof("read01.tns"))
            return show(1, "Move sense to a shorter path.");
        path[i] = src[i];
        if (src[i] == '/' || src[i] == '\\')
            offset = i + 1;
    }
    if (!offset || r->n >= sizeof(r->text))
        return show(1, "Could not create report.");
    volatile int* err = error_number();
    for (unsigned a = 0; a < 10; a++)
        for (unsigned b = !a; b < 10; b++) {
            msg[10] = (char)('0' + a);
            msg[11] = (char)('0' + b);
            for (unsigned k = 0; k < sizeof("read01.tns") - 1; k++)
                path[offset + k] = msg[6 + k];
            path[offset + 10] = 0;
            *err = 0;
            void* f = open_file(path, "rb");
            if (f) {
                if (close_file(f))
                    return show(2, "Could not check the report folder.");
                continue;
            }
            if (*err != 2)
                return show(2, "Could not check the report folder.");
            f = open_file(path, "wb");
            if (!f)
                return show(2, "Could not open a report. Check free space.");
            unsigned n = write_file(r->text, 1, r->n, f);
            if (close_file(f) || n != r->n)
                return show(3, "Report incomplete. Check free space.");
            return show(0, msg);
        }
    return show(4, "Move old reports out of this folder.");
}
__attribute__((section(".start"))) int main(int argc, char** argv) {
    if (argc < 1 || !argv || !argv[0] || !hwtype() || subtype() != 0 || !available(0) ||
        !available(2) || !available(3) || !available(61))
        return 1;
    struct cx_power p;
    struct cx_panel l;
    unsigned flags = cx_read_stock(*(volatile const uint32_t*)0x10000020, &p, &l);
    if (!flags)
        return show(1, "No supported stock sensor data.");
    struct report r;
    render(&r, flags, &p, &l);
    return save(argv[0], &r);
}

/* Link the actual complete misc.c and mem.c, with section GC. No CPU/NAND.
 * Touchpad is an observing stub; GPIO/APB dispatch and guards are production C. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "emu.h"
#include "misc.h"
#include "mem.h"

uint32_t product = 0x110, features, asic_user_flags;
static unsigned changes, resets, invalid;
void touchpad_gpio_reset(void) { ++resets; }
void touchpad_gpio_change(void) { ++changes; }
void warn(const char *fmt, ...) { (void)fmt; }
void pn_bad_access(uint32_t a, uint32_t v, unsigned w, int wr) {
    (void)a; (void)v; (void)w; (void)wr; ++invalid;
}
void pn_pl022_fault(const char *s, uint32_t a, uint32_t v, uint32_t w, int wr) {
    (void)s; (void)a; (void)v; (void)w; (void)wr; assert(0);
}
void pn_pwm_fault(const char *s, uint32_t a, uint32_t w, int wr) {
    (void)s; (void)a; (void)w; (void)wr; assert(0);
}
extern void apb_set_map(int, uint32_t (*)(uint32_t), void (*)(uint32_t,uint32_t));
extern uint8_t apb_read_byte(uint32_t);
extern void apb_write_byte(uint32_t,uint8_t);
extern void apb_write_word(uint32_t,uint32_t);

static void rmw(void) {
    gpio_reset();
    gpio.output.b[1] = 0x61; /* A distinct port must survive both stock operations. */
    uint32_t a = 0x90000154;
    assert(apb_read_byte(a) == 0);
    apb_write_byte(a, apb_read_byte(a) | 0x10);
    assert(apb_read_byte(a) == 0x10);
    apb_write_byte(a, apb_read_byte(a) | 0x08);
    assert(apb_read_byte(a) == 0x18);
    assert(gpio.output.b[1] == 0x61);
}

int main(int argc, char **argv) {
    apb_set_map(0, gpio_read, gpio_write);
    if (argc == 2 && strcmp(argv[1], "rmw") == 0) { rmw(); puts("stock-rmw passed"); return 0; }
    _Static_assert(sizeof(gpio_state) == 48, "serialized GPIO layout changed");
    gpio_reset();
    assert(resets == 1 && gpio.direction.w == UINT64_MAX && gpio.output.w == 0);
    assert(gpio.input.w == UINT64_C(0x00001000071F001F));
    const unsigned off[] = {0x10,0x14,0x1c,0x20,0x24};
    unsigned cases = 0;
    for (unsigned r=0;r<5;r++) for (unsigned p=0;p<8;p++) {
        gpio_reset();
        gpio_state expected = gpio;
        uint8_t v = 0xa5 ^ (p*7+r);
        union gpio_reg *fields[] = {&expected.direction,&expected.output,&expected.invert,&expected.sticky,&expected.unknown_24};
        fields[r]->b[p] = v;
        apb_write_byte(0x90000000 + p*64 + off[r], v);
        assert(memcmp(&gpio,&expected,sizeof(gpio)) == 0);
        assert(apb_read_byte(0x90000000 + p*64 + off[r]) == v);
        ++cases;
    }
    /* Wide writes must still be narrowed to the modeled byte. Every port
     * reaches the original shift expression, so UBSan rejects a mask-only fix. */
    for (unsigned p=0;p<8;p++) {
        gpio_reset(); changes=0;
        apb_write_word(0x90000014+p*64, 0xfedcba0a);
        assert(gpio.output.b[p] == 10 && changes == (p==0));
        apb_write_word(0x90000014+p*64, 0xabcd000a);
        assert(changes == (p==0));
        apb_write_byte(0x90000010+p*64, 0xf5);
        assert(changes == 2*(p==0));
        ++cases;
    }
    rmw(); ++cases;
    gpio_reset(); changes=0;
    gpio_write(0x90000014, 2); assert(changes==1);
    gpio_write(0x90000014, 2); assert(changes==1);
    gpio_write(0x90000014, 3); assert(changes==1);
    gpio_write(0x90000014, 11); assert(changes==2);
    ++cases;
    gpio_state before=gpio;
    gpio_write(0x90000148,1); gpio_write(0x90000144,1); gpio_write(0x9000014c,1);
    assert(memcmp(&before,&gpio,sizeof(gpio))==0); ++cases;
    (void)gpio_read(0x90000168); gpio_write(0x90000168,1);
    assert(invalid==2); ++cases;
    printf("{\"passed\":true,\"cases\":%u,\"actual_misc_mem_C\":true,\"guest_executed\":false,\"NAND_opened\":false}\n", cases);
}

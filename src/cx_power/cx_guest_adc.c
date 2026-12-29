/* SPDX-License-Identifier: MIT
 * First-generation CX ADC owner for the 6.4 class-4 service. Calibration
 * is copied from the stock owner. All sample values are fresh conversions.
 */
#include "monitor.h"
#define ENTRY(name) __attribute__((section(".cx." name), used, noinline))
#define WORD(a) (*(volatile uint32_t*)(uintptr_t)(a))

#include "cx_guest_adc.h"

struct adc_state {
    struct cx_adc_input source;
    uint32_t ready, errors, count;
    uint32_t commands[10];
    int32_t latest[8];
    uint32_t sampled;
};
__attribute__((section(".cx.state"))) struct adc_state cx_adc;

ENTRY("probe") int cx_adc_probe(void) {
    return cx_adc_features(cx_adc.source.features) && cx_adc.source.policy <= CX_ADC_PERCENT &&
           cx_adc.source.calibration.nominal && cx_adc.source.calibration.reference &&
           (WORD(0x900a0000) & 0xffffff) == 0x101;
}

/* The task's ADC service already serializes a request. Mask IRQ and FIQ
 * only for a single conversion, restoring unrelated PMU and ADC state. */
static int32_t once(unsigned channel) {
    volatile uint32_t* ctrl = (volatile uint32_t*)0xc4000000;
    volatile uint32_t* ch = ctrl + 64 + 8 * channel;
    volatile uint32_t* pmu = (volatile uint32_t*)0x900b0000;
    uint32_t flags, saved;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(flags), "=&r"(saved)::"cc", "memory");
    uint32_t pg = pmu[6], pg2 = pmu[8];
    int32_t value = -1;
    pmu[8] = pg2 & ~16u;
    pmu[6] = pg & ~16u;
    uint32_t shift = 4u * channel, mask = 15u << shift;
    /* Stock leaves bit 1 latched after a single sample. It is not a
     * pending conversion (bit 0). Preserve inherited flags on W1C. */
    uint32_t pending = ctrl[1] & mask;
    /* After Boot1, a completed polled one-shot can still have both bits
     * set. On the first read of each channel discard just its completion
     * bit and measure again. Never steal a live IRQ or a DMA result. */
    uint32_t bit = 1u << shift;
    if (!(cx_adc.sampled & bit)) {
        cx_adc.sampled |= bit;
        if (pending == (3u << shift) && !(ctrl[2] & mask) && ch[2] == 1 && !ch[3]) {
            ctrl[1] = bit;
            pending = ctrl[1] & mask;
        }
    }
    if (!(pending & ~(2u << shift))) {
        uint32_t enable = ctrl[2], cfg = ch[1], count = ch[2], address = ch[3];
        ctrl[2] = enable & ~mask;
        ch[1] = ~0u;
        ch[2] = 1;
        ch[3] = 0;
        ch[0] = 1;
        for (unsigned i = 0; i < 32768; ++i)
            if (ctrl[1] & (1u << shift)) {
                uint32_t raw = ch[4];
                if (raw < 65536u)
                    value = (int32_t)raw;
                break;
            }
        ctrl[1] = (3u << shift) & ~pending;
        ch[3] = address;
        ch[2] = count;
        ch[1] = cfg;
        ctrl[2] = enable;
    }
    pmu[6] = pg;
    pmu[8] = pg2;
    __asm__ volatile("msr cpsr_c,%0" ::"r"(flags) : "cc", "memory");
    return value;
}

static int sample(unsigned ch, int32_t* raw) {
    int32_t readings[10];
    for (unsigned i = 0; i < 10; ++i) {
        readings[i] = once(ch);
        if (readings[i] < 0)
            return CX_MISSING;
        cx_adc.count++;
    }
    return cx_adc_reduce(readings, raw);
}

/* The stock monitor starts each VSYS check with the nominal reference.
 * A low supply requires a live ADC3 reference and another VSYS conversion.
 * Commit a new scale only if both are available and the result is valid. */
static int voltage(unsigned ch, int32_t raw, int32_t* value) {
    struct cx_calibration* c = &cx_adc.source.calibration;
    if (cx_adc.source.policy == CX_ADC_DIRECT && ch != 0) {
        /* The original BattMon doubles raw VSYS and both port channels
         * directly. Only the pack uses the factory transfer function. */
        *value = (raw * 6450 + 500) / 1000;
        return CX_OK;
    }
    if (cx_adc.source.policy == CX_ADC_PERCENT && ch == 2) {
        /* 3.9.1 and 4.0.0 normalize to a percentage each measurement
         * cycle. Only boards with the reference input measure ADC3. */
        int32_t reference = 0;
        if ((cx_adc.source.features & 0x80u) && sample(3, &reference))
            return CX_MISSING;
        uint32_t candidate = reference > 78 ? (uint32_t)reference * 100 / 77 : 100;
        if (cx_adc_scaled(c, 2, raw, candidate, value))
            return CX_MISSING;
        c->reference = candidate;
        return CX_OK;
    }
    if (ch != 2)
        return cx_adc_voltage(c, ch, raw, value);
    /* Interrupts are enabled between conversions. The last good reference
     * must stay visible during the two provisional low-voltage reads. */
    uint32_t candidate = c->nominal;
    if (cx_adc_scaled(c, 2, raw, candidate, value))
        return CX_MISSING;
    if (*value <= 3400) {
        int32_t reference;
        if (sample(3, &reference) || reference <= 0 || sample(2, &raw))
            return CX_MISSING;
        candidate = (uint32_t)reference;
        if (cx_adc_scaled(c, 2, raw, candidate, value))
            return CX_MISSING;
        if (*value > 3400) {
            candidate = c->nominal;
            if (cx_adc_scaled(c, 2, raw, candidate, value))
                return CX_MISSING;
        }
    }
    c->reference = candidate;
    return CX_OK;
}

ENTRY("control") void cx_adc_control(void* device, uint32_t* request) {
    (void)device;
    uint32_t op = request[0];
    request[2] = 0;
    if (op >= 1000 && op < 1010)
        cx_adc.commands[op - 1000]++;
    if (op == 1 || op == 101) {
        if (!cx_adc.ready)
            cx_adc.sampled = 0;
        cx_adc.ready = cx_adc_probe();
        if (!cx_adc.ready)
            request[2] = (uint32_t)-6;
        return;
    }
    if (op == 7 || op == 100) {
        cx_adc.ready = 0;
        return;
    }
    if (op == 103) {
        request[3] = 0;
        return;
    }
    uint32_t pin = request[3];
    request[2] = (uint32_t)-6;
    request[3] = ~0u;
    if (!cx_adc.ready || (op != 1001 && op != 1002))
        return;
    /* Logical input 1 is the pack, 3 is VSYS. Only expose mapped signals. */
    unsigned ch;
    switch (pin) {
    case 1:
        ch = 0;
        break;
    case 3:
        ch = 2;
        break;
    case 6:
        ch = 5;
        break;
    case 7:
        ch = 6;
        break;
    default:
        return;
    }
    cx_adc.latest[pin] = -1;
    int32_t raw, value;
    if (sample(ch, &raw) || (op == 1002 && voltage(ch, raw, &value))) {
        cx_adc.errors++;
        return;
    }
    if (op == 1001)
        value = raw;
    cx_adc.latest[pin] = value;
    request[3] = (uint32_t)value;
    request[2] = 0;
}

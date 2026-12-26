/* Declarations for misc.c */

#ifndef _H_MISC
#define _H_MISC

#include <stdint.h>
#include <time.h>
#include "cm_identity_profile.h"

#ifdef __cplusplus
extern "C" {
#endif

extern bool on_irq;
/* Set once by the explicit headless CLI; never changed by guest writes/reset. */
extern uint32_t pn_cm_identity_profile;

// We can't include emu.h here, so only a "forward-typedef"
typedef struct emu_snapshot emu_snapshot;

void sdramctl_write_word(uint32_t addr, uint32_t value);

typedef struct memctl_cx_state {
    uint32_t status, config;
    uint32_t nandctl_ecc_memcfg;
} memctl_cx_state;

void memctl_cx_reset(void);
uint32_t memctl_cx_read_word(uint32_t addr);
void memctl_cx_write_word(uint32_t addr, uint32_t value);

union gpio_reg { uint64_t w; uint8_t b[8]; };
typedef struct gpio_state {
        union gpio_reg direction;
        union gpio_reg output;
        union gpio_reg input;
        union gpio_reg invert;
        union gpio_reg sticky;
        union gpio_reg unknown_24;
} gpio_state;
extern gpio_state gpio;

void gpio_reset();
uint32_t gpio_read(uint32_t addr);
void gpio_write(uint32_t addr, uint32_t value);

struct timer {
    uint16_t ticks;
    uint16_t start_value;     /* Write value of +00 */
    uint16_t value;           /* Read value of +00  */
    uint16_t divider;         /* Value of +04 */
    uint16_t control;         /* Value of +08 */
};

struct timerpair {
    struct timer timers[2];
    uint16_t completion_value[6];
    uint8_t int_mask;
    uint8_t int_status;
};

typedef struct timer_state {
    struct timerpair pairs[3];
} timer_state;

uint32_t timer_read(uint32_t addr);
void timer_write(uint32_t addr, uint32_t value);
void timer_reset(void);

void xmodem_send(const char *filename);

typedef struct serial_state {
    uint8_t rx_char;
    uint8_t interrupts;
    uint8_t DLL;
    uint8_t DLM;
    uint8_t IER;
    uint8_t LCR;
} serial_state;

bool serial_suspend(emu_snapshot *snapshot);
bool serial_resume(const emu_snapshot *snapshot);
void serial_reset(void);
uint32_t serial_read(uint32_t addr);
void serial_write(uint32_t addr, uint32_t value);

typedef struct serial_cx_state {
    uint8_t rx_char;
    uint8_t rx;
    uint32_t cr;
    uint16_t int_status;
    uint16_t int_mask;
} serial_cx_state;

bool serial_cx_suspend(emu_snapshot *snapshot);
bool serial_cx_resume(const emu_snapshot *snapshot);
void serial_cx_reset(void);
uint32_t serial_cx_read(uint32_t addr);
void serial_cx_write(uint32_t addr, uint32_t value);
void serial_byte_in(uint8_t byte);

typedef struct fastboot_state {
    uint32_t mem[0x1000 / sizeof(uint32_t)];
} fastboot_state;

uint32_t fastboot_cx_read(uint32_t addr);
void fastboot_cx_write(uint32_t addr, uint32_t value);

/* Validation-only PL022 state; explicit serialization, never native struct IO. */
#define PN_PL022_SNAPSHOT_VER 0x504e0004u
typedef struct pn_pl022_state {
    uint32_t known, origin, asic_known, asic_origin, asic_power, written_mask;
    uint32_t cr0, cr1, cpsr, imsc, dmacr, overrun;
    uint32_t tx_head, tx_count, rx_head, rx_count, rx_known;
    uint16_t tx[8], rx[8];
} pn_pl022_state;
const pn_pl022_state *pn_pl022_observe(void);
uint32_t pn_pl022_status(void);
uint32_t pn_pl022_raw_interrupts(void);
void pn_pl022_reset(void);
void pn_pl022_apb_guard(uint32_t address, uint32_t width, int writing);
uint32_t pn_pl022_asic_read(uint32_t address);
void pn_pl022_asic_write(uint32_t address, uint32_t value);
bool pn_pl022_suspend(emu_snapshot *snapshot);
bool pn_pl022_resume(const emu_snapshot *snapshot);
void pn_pl022_fault(const char *reason, uint32_t address, uint32_t value,
                    uint32_t width, int writing);
void pn_pl022_event(unsigned kind, uint32_t value, unsigned known, unsigned bits);

uint32_t spi_cx_read(uint32_t addr);
void spi_cx_write(uint32_t addr, uint32_t value);

typedef struct watchdog_state {
    uint32_t load;
    uint32_t value;
    uint8_t control;
    uint8_t interrupt;
    uint8_t locked;
} watchdog_state;

void watchdog_reset();
uint32_t watchdog_read(uint32_t addr);
void watchdog_write(uint32_t addr, uint32_t value);

uint32_t unknown_9008_read(uint32_t addr);
void unknown_9008_write(uint32_t addr, uint32_t value);

typedef struct rtc_state {
    time_t offset;
} rtc_state;

void rtc_reset();
uint32_t rtc_read(uint32_t addr);
void rtc_write(uint32_t addr, uint32_t value);

uint32_t misc_read(uint32_t addr);
void misc_write(uint32_t addr, uint32_t value);

typedef struct pmu_state {
        uint32_t clocks_load;
        uint32_t wake_mask;
        uint32_t disable;
        uint32_t disable2;
        uint32_t clocks;
        bool on_irq_enabled;
} pmu_state;
extern pmu_state pmu;

bool pn_usb_pmu_applies(void);
uint32_t pn_usb_pmu_ready_mask(void);
uint32_t pn_usb_pmu_missing(unsigned controller);
void pmu_reset(void);
uint32_t pmu_read(uint32_t addr);
void pmu_write(uint32_t addr, uint32_t value);

struct cx_timer {
    uint32_t load;
    uint32_t value;
    uint8_t prescale;
    uint8_t control;
    uint8_t interrupt;
    uint8_t reload;
};

typedef struct timer_cx_state {
    struct cx_timer timer[3][2];
} timer_cx_state;

uint32_t timer_cx_read(uint32_t addr);
void timer_cx_write(uint32_t addr, uint32_t value);
void timer_cx_reset(void);

typedef struct hdq1w_state {
    uint8_t lcd_contrast;
} hdq1w_state;
extern hdq1w_state hdq1w;

/* Preserve the old one-byte hdq1w snapshot ABI; full-word state is separate. */
#define PN_PWM_SNAPSHOT_VER 0x504e0005u
typedef struct pn_pwm_state { uint32_t value, known, origin; } pn_pwm_state;
const pn_pwm_state *pn_pwm_observe(void);
void pn_pwm_reset(void);
void pn_pwm_apb_guard(uint32_t address, uint32_t width, int writing);
uint32_t pn_pwm_read(uint32_t address);
void pn_pwm_write(uint32_t address, uint32_t value);
bool pn_pwm_suspend(emu_snapshot *snapshot);
bool pn_pwm_resume(const emu_snapshot *snapshot);
void pn_pwm_fault(const char *reason, uint32_t address, uint32_t width, int writing);
void pn_pwm_event(unsigned writing, uint32_t value, unsigned origin);

void hdq1w_reset(void);
uint32_t hdq1w_read(uint32_t addr);
void hdq1w_write(uint32_t addr, uint32_t value);

typedef struct led_state {
    uint32_t regs[5];
} led_state;

/* Standalone first-generation CX LED controller. A zeroed device starts
 * with its write gate closed. Preserve the legacy B00 bank independently. */
typedef struct pn_cx_led_state {
    uint32_t command;
    uint32_t enabled;
} pn_cx_led_state;
const pn_cx_led_state *pn_observe_cx_led(void);
bool pn_cx_led_suspend(emu_snapshot *snapshot);
bool pn_cx_led_resume(const emu_snapshot *snapshot, bool extended);
void led_reset(void);
uint32_t led_read_word(uint32_t addr);
void led_write_word(uint32_t addr, uint32_t value);

uint32_t spi_read_word(uint32_t addr);
void spi_write_word(uint32_t addr, uint32_t value);

uint8_t sdio_read_byte(uint32_t addr);
uint16_t sdio_read_half(uint32_t addr);
uint32_t sdio_read_word(uint32_t addr);
void sdio_write_byte(uint32_t addr, uint8_t value);
void sdio_write_half(uint32_t addr, uint16_t value);
void sdio_write_word(uint32_t addr, uint32_t value);

uint32_t sramctl_read_word(uint32_t addr);
void sramctl_write_word(uint32_t addr, uint32_t value);

struct adc_channel {
    uint32_t unknown;
    uint32_t count;
    uint32_t address;
    uint16_t value;
    uint16_t speed;
};

typedef struct adc_state {
    uint32_t int_status;
    uint32_t int_mask;
    struct adc_channel channel[7];
} adc_state;

void adc_reset();
uint32_t adc_read_word(uint32_t addr);
void adc_write_word(uint32_t addr, uint32_t value);

// CX2: 0x900B0000
uint32_t adc_cx2_read_word(uint32_t addr);
void adc_cx2_write_word(uint32_t addr, uint32_t value);

// The peripherals in misc.c have trivial suspend/resume ops, so don't need
// separate functions each. Note: serial/serial_cx is in serial.c instead.
bool misc_suspend(emu_snapshot *snapshot);
bool misc_resume(const emu_snapshot *snapshot);

#ifdef __cplusplus
}
#endif

#endif

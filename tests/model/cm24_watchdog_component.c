/* Isolated component: unchanged SP805, scheduler and interrupt controller.
 * No guest scheduler, NAND, file system, display, physical device or clock
 * callback is substituted. Only host observation/error callbacks are supplied.
 * Native ARM feed/clock/division instructions run separately through Unicorn.
 */
#include <assert.h>
#include <stdlib.h>
#include "core-usb-pmu-pl022-v2/emu.h"
#include "core-usb-pmu-pl022-v2/cpu.h"
#include "core-usb-pmu-pl022-v2/misc.c"
#include "core-usb-pmu-pl022-v2/schedule.c"
#include "core-usb-pmu-pl022-v2/interrupt.c"

uint32_t product=0x110,cpu_events;
int cycle_count_delta;
arm_state arm;
static uint32_t seconds,events,warnings,int_checks;
void cpu_int_check(void) {++int_checks;}
void pn_schedule_second(void) {++seconds;}
void pn_schedule_reset(void) {}
void pn_schedule_event(int n) {assert(n==SCHED_WATCHDOG);++events;}
void warn(const char *format,...) {(void)format;++warnings;}
void error(const char *format,...) {(void)format;abort();}
uint32_t bad_read_word(uint32_t a) {(void)a;abort();}
void bad_write_word(uint32_t a,uint32_t v) {(void)a;(void)v;abort();}
#define API __attribute__((visibility("default")))

API void pnwd_init(const uint32_t *rates,uint32_t load,uint32_t value,
                   uint32_t control,uint32_t ris,uint32_t locked) {
    memset(&sched,0,sizeof sched);memset(&arm,0,sizeof arm);
    memcpy(sched.clock_rates,rates,6*sizeof(uint32_t));
    for(int i=0;i<SCHED_NUM_ITEMS;++i)sched.items[i].second=-1;
    cpu_events=cycle_count_delta=seconds=events=warnings=int_checks=0;
    sched.next_cputick=rates[CLOCK_CPU];sched.next_index=-1;
    cycle_count_delta=-(int)rates[CLOCK_CPU];
    int_reset();watchdog_reset();
    watchdog.load=load;watchdog.value=value;watchdog.control=control;
    watchdog.interrupt=ris;watchdog.locked=locked;
    /* Fixture starts at an explicit new period, not the captured partial one. */
    watchdog_reload();
}
API void pnwd_write(uint32_t address,uint32_t value) {watchdog_write(address,value);}
API uint32_t pnwd_read(uint32_t address) {return watchdog_read(address);}
API uint32_t pnwd_get(uint32_t n) {
    switch(n) {
    case 0:return watchdog.load;case 1:return watchdog.control;
    case 2:return watchdog.interrupt;case 3:return watchdog.locked;
    case 4:return cpu_events;case 5:return seconds;case 6:return events;
    case 7:return warnings;case 8:return int_checks;case 9:return EVENT_RESET;
    default:abort();
    }
}
API void pnwd_advance_ms(uint32_t milliseconds) {
    /* Exercise the original event scheduler at bounded CPU-clock increments. */
    assert(sched.clock_rates[CLOCK_CPU]%1000==0);
    for(uint32_t i=0;i<milliseconds;++i) {
        cycle_count_delta+=(int)(sched.clock_rates[CLOCK_CPU]/1000);
        sched_process_pending_events();
    }
}

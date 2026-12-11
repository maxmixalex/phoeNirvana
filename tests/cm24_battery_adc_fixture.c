/* SPDX-License-Identifier: MIT
 * Component-only MMIO fixture. ADC operations execute the complete generated
 * model misc.c implementation. PMU tests cover only the two saved gate words;
 * no clock, CPU IRQ delivery or whole-system PMU claim follows. */
#include <stdint.h>
#include <string.h>
#include "emu.h"
#include "misc.h"
#include "interrupt.h"
#include "cm_adc_input.h"
#define EX __attribute__((visibility("default")))
uint32_t product=0x110,features,asic_user_flags;
static uint32_t faults;
void int_set(uint32_t n,bool active){(void)active;if(n!=INT_ADC)faults++;}
uint32_t bad_read_word(uint32_t a){(void)a;faults++;return ~0u;}
void bad_write_word(uint32_t a,uint32_t v){(void)a;(void)v;faults++;}
EX uint32_t test_faults(void){return faults;}
EX uint32_t test_input(uint32_t raw){return pn_cm_adc_input_set(raw);}
EX uint32_t test_conversions(void){return pn_cm_adc_input_observe()->conversions;}
EX uint32_t test_adc_read(uint32_t a){return adc_read_word(a);}
EX void test_adc_write(uint32_t a,uint32_t v){adc_write_word(a,v);}
EX uint32_t test_pmu_read(uint32_t a){
    if(a==0x900b0018)return pmu.disable;
    if(a==0x900b0020)return pmu.disable2;
    faults++;return ~0u;
}
EX void test_pmu_write(uint32_t a,uint32_t v){
    if(a==0x900b0018)pmu.disable=v;
    else if(a==0x900b0020)pmu.disable2=v;
    else faults++;
}
EX void test_restore(uint32_t disable,uint32_t disable2){
    faults=0;adc_reset();pmu.disable=disable;pmu.disable2=disable2;
}

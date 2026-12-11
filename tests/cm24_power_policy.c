/* SPDX-License-Identifier: MIT */
#include "../src/power/cm24_native_battery.h"
#include <assert.h>
#include <stdio.h>
struct sample { unsigned mv,raw,low,count,index; enum pncm_power_state expected; };
int main(void) {
    /* Classification only; these values are not simulated driver success. */
    static const struct sample cases[]={
        {3399,793,0,8,3,PNCM_POWER_CRITICAL},
        {3400,793,0,8,3,PNCM_POWER_LOW},
        {3649,852,0,8,3,PNCM_POWER_LOW},
        {3650,852,0,8,3,PNCM_POWER_NORMAL},
        {3981,930,1,8,0,PNCM_POWER_LOW},
        {3981,930,0,8,4,PNCM_POWER_LOW},
        {3981,930,0,8,6,PNCM_POWER_LOW},
        {3981,930,0,7,4,PNCM_POWER_NORMAL},
        {3981,930,0,9,0,PNCM_POWER_UNKNOWN},
        {3981,930,0,8,7,PNCM_POWER_UNKNOWN},
        {3981,1024,0,8,0,PNCM_POWER_UNKNOWN},
        {5001,1023,0,8,0,PNCM_POWER_UNKNOWN},
        {5000,1023,0,8,0,PNCM_POWER_NORMAL},
        {0,0,0,0,0,PNCM_POWER_CRITICAL}
    };
    for(unsigned i=0;i<sizeof cases/sizeof cases[0];++i) {
        const struct sample *s=&cases[i];
        assert(pncm_power_classify(s->mv,s->raw,s->low,s->count,s->index)==s->expected);
    }
    puts("14 power admission boundary cases passed");
    return 0;
}

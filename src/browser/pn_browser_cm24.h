/* SPDX-License-Identifier: MIT */
#ifndef PHOE_BROWSER_CM24_H
#define PHOE_BROWSER_CM24_H
#include <stdint.h>
int pnbc_cm24_enabled(uint32_t,uint32_t);
void pnbc_cm24_command(uint32_t,uint32_t);
void pnbc_cm24_directory_event(uint32_t,int32_t);
#endif

/* SPDX-License-Identifier: MIT */
#include <stdint.h>
#include "outer_bindings.h"
/* Separate translation unit: consumers cannot constant-fold the template.
 * No runtime writer exists. The verified pre-OS SRAM binder is the sole writer
 * and never changes the private resident page-table protections. */
const uint32_t pnret_cm24_outer_sectors = PNOUT_SECTORS;

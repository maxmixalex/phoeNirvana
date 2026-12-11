#include <stddef.h>
#include <stdio.h>
#include "cpu.h"

/* Actual unchanged model header, host x86_64 only. No guest/model is linked. */
_Static_assert(sizeof(arm_state) == 204, "PN0106 ARM layout differs");
_Static_assert(offsetof(arm_state, reg) == 0, "register layout");
_Static_assert(offsetof(arm_state, cpsr_low28) == 64, "CPSR layout");
_Static_assert(offsetof(arm_state, cpsr_n) == 68, "N layout");
_Static_assert(offsetof(arm_state, cpsr_z) == 69, "Z layout");
_Static_assert(offsetof(arm_state, cpsr_c) == 70, "C layout");
_Static_assert(offsetof(arm_state, cpsr_v) == 71, "V layout");
_Static_assert(offsetof(arm_state, control) == 72, "control layout");
_Static_assert(offsetof(arm_state, translation_table_base) == 76, "TTBR layout");
int main(void) {
    puts("{\"arm_bytes\":204,\"registers\":0,\"cpsr_low28\":64,\"NZCV\":[68,69,70,71],\"control\":72,\"ttbr\":76}");
    return 0;
}

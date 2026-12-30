/* SPDX-License-Identifier: MIT */
#ifndef PN_WARM_STATE_H
#define PN_WARM_STATE_H
#include "pn_switch.h"
#include "warm_layout.h"
struct pw_state {
    uint32_t magic, model, running, decoder;
    struct pn_switch_choices choices;
    uint32_t context[512];
    uint32_t bindings[768];
};
_Static_assert(__builtin_offsetof(struct pw_state, context) == PW_CONTEXT, "retained context");
_Static_assert(PW_DATA + sizeof(struct pw_state) <= PW_BYTES, "resident boot selection");
#endif

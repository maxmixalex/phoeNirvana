/* SPDX-License-Identifier: MIT */
#ifndef PN_GUEST_IDENTITY_H
#define PN_GUEST_IDENTITY_H
#include "pn_platform_identity.h"

/* Borrowed from the current launch. NULL if the provider isn't available. */
const struct pn_platform_identity* pn_guest_identity(void);
/* Manufacturing product (not product << 4) and untruncated hardware revision.
 * Returns 1 on success. Leaves both destinations alone on failure. */
int pn_guest_board(uint32_t* product, uint32_t* revision);
const char* pn_guest_usb_name(uint32_t product);
#endif

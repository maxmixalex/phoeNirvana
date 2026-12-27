/* SPDX-License-Identifier: MIT */
#ifndef PN_CM_USB_INFO_H
#define PN_CM_USB_INFO_H
#include <stdint.h>
/* Only the original getNodeInfo record, before its unchanged serializers.
 * No USB descriptor, transport selection, storage, battery or OS field. */
#define PNCU_NODE_MIN_BYTES 0xd7u
int pncu_apply_identity(void* node, uint32_t bytes, uint32_t product, uint32_t revision);
uint32_t pncm_usb_get_node_info_c(void* node);
#endif

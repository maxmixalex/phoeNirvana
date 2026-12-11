/* GPL-3.0: opt-in external VBUS input for the pinned legacy CM model. */
#ifndef PN_USB_CABLE_H
#define PN_USB_CABLE_H
#include <stdbool.h>
#include <stdint.h>

enum pn_usb_cable_status {
    PN_CABLE_APPLIED = 0, PN_CABLE_UNCHANGED = 1,
    PN_CABLE_MODEL = -1, PN_CABLE_CONTROLLER = -2,
    PN_CABLE_MODE_UNKNOWN = -3, PN_CABLE_MODE = -4,
    PN_CABLE_GATED = -5, PN_CABLE_LEVELS = -6,
    PN_CABLE_HOST_BUSY = -7, PN_CABLE_SECONDARY_ACTIVE = -8
};
typedef struct pn_usb_cable_receipt {
    int32_t status;
    uint32_t controller, present, mode, known_modes, missing_gates;
    uint32_t otg_before, otg_after, latched_edges;
    uint32_t irq_before, irq_after;
} pn_usb_cable_receipt;

/* The frontend separately requires a quiescent host transport. This operation
 * only changes OTG input/edge latches and calls the existing interrupt path. */
int pn_usb_vbus_event(unsigned controller, bool present,
                      pn_usb_cable_receipt *receipt);
#endif

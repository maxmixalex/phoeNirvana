/* Functional integration inference from ordinary stock shutdown ordering:
 * B0's known B-device comparator/status register remains readable when its
 * packet engine is gated. This is a distinct MODEL register domain, not a
 * measured TI power-domain claim. B4 shared state and host/unknown input
 * combinations are excluded. All packet-engine accesses keep existing gates.
 */
#include "cm_power.h"
static bool pn_cm_otg_status_domain(uint32_t a,uint32_t width,int writing,uint32_t missing) {
    if(writing || width!=4u || a!=0xb00001a4u || !missing ||
       (product&~15u)!=0x110u || pn_usbmode_known_mask()!=3u ||
       (pn_usbmode_value(1)&3u)!=0u ||
       ((pn_usbmode_value(0)&3u)!=0u && (pn_usbmode_value(0)&3u)!=2u)) return false;
    uint32_t inputs=usb.otgsc&0x1f00u;
    if(inputs!=0x0f00u && inputs!=0x1100u) return false;
    pn_cm_otg_retained_read(a,usb.otgsc,missing);return true;
}

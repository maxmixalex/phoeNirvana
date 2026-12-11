/* Diagnostic extension, disabled unless the frontend explicitly opts in.
 * This returns the EXISTING serialized OTGSC word. It does not establish an
 * always-on clock domain, electrical input validity while gated, or TI CM
 * register accessibility. It exists to inspect later stock software branches
 * without changing the default gate-fault behavior or pretending qualification.
 * No PC/address-of-caller matching is used. Writes and other registers retain
 * the original gate contract. B4 is excluded because the old core shares state.
 */
extern bool pn_gated_otg_diagnostic_enabled;
void pn_gated_otg_diagnostic_read(uint32_t address, uint32_t value, uint32_t missing);

static bool pn_gated_otg_diagnostic_allow(uint32_t address, uint32_t width,
                                        int writing, uint32_t missing) {
    if (!pn_gated_otg_diagnostic_enabled || !missing || writing || width != 4 ||
        address != 0xb00001a4u || (product & ~0xfu) != 0x110u ||
        pn_usbmode_known_mask() != 3u ||
        ((pn_usbmode_value(0) & 3u) != 2u && (pn_usbmode_value(0) & 3u) != 0u) ||
        (pn_usbmode_value(1) & 3u) != 0u)
        return false;
    const uint32_t inputs = usb.otgsc & 0x1f00u;
    if (inputs != 0x0f00u && inputs != 0x1100u)
        return false;
    pn_gated_otg_diagnostic_read(address, usb.otgsc, missing);
    return true;
}

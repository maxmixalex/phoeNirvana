/* Offline CX64 watchdog qualification only. No physical reset semantics. */
#ifndef PN_CX64_WATCHDOG_RESET_AUDIT_H
#define PN_CX64_WATCHDOG_RESET_AUDIT_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
struct pncx_nand_reset_evidence {
    uint8_t media_sha256[32], controller_sha256[32];
    uint32_t raw_bytes, dirty_blocks, controller_known, remaining_address_bytes;
};
void pncx_watchdog_reset_source(uint32_t control,uint32_t interrupt,uint32_t load);
void pncx_nonwatchdog_reset_source(uint32_t address,uint32_t value);
void pncx_machine_reset_after(void);
int pncx_reset_snapshot_ready(void);
int pncx_nand_reset_evidence(struct pncx_nand_reset_evidence *out);
#ifdef __cplusplus
}
#endif
#endif

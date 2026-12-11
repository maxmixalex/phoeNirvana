/* Bounded functional CM power profile; inferred integration, no chip-ID claim. */
#ifndef PN_CM_POWER_H
#define PN_CM_POWER_H
#include <stdint.h>
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct emu_snapshot emu_snapshot;
struct pn_cm_dma_channel { uint32_t source,destination,lli,control,configuration; };
struct pn_cm_dma_state {
    uint32_t known,configuration,raw_terminal,raw_error;
    struct pn_cm_dma_channel channel[2];
    uint32_t transfers,bytes;
};
const struct pn_cm_dma_state *pn_cm_dma_observe(void);
void pn_cm_dma_reset(void);
uint32_t pn_cm_dma_read(uint32_t);
void pn_cm_dma_write(uint32_t,uint32_t);
bool pn_cm_dma_suspend(emu_snapshot *);
bool pn_cm_dma_resume(const emu_snapshot *);
uint32_t pn_cm_dma_enabled(void);
struct pn_cm_sleep_state {
    uint32_t known,armed,wake_pending,reason,command,entries,wakes,masked_on;
};
const struct pn_cm_sleep_state *pn_cm_sleep_observe(void);
void pn_cm_sleep_reset(void);
uint32_t pn_cm_sleep_reason(void);
void pn_cm_sleep_ack(uint32_t);
void pn_cm_sleep_command(uint32_t);
void pn_cm_sleep_on_pressed(void);
bool pn_cm_sleep_blocks(void);
bool pn_cm_sleep_wake_pending(void);
void pn_cm_sleep_wfi_completed(void);
bool pn_cm_sleep_suspend(emu_snapshot *);
bool pn_cm_sleep_resume(const emu_snapshot *);
void pn_cm_sleep_event(const char *,uint32_t,uint32_t);
void pn_cm_power_fault(const char *,uint32_t,uint32_t,int);
void pn_cm_otg_retained_read(uint32_t,uint32_t,uint32_t);
#ifdef __cplusplus
}
#endif
#endif

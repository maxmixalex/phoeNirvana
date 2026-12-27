/* Temporary use of the native modern SRAM save/restore contract. */
#ifndef PN_CM_POWER_BORROW_H
#define PN_CM_POWER_BORROW_H
#include <stdint.h>
#include <stddef.h>
/* The non-CAS Nucleus save table and the resume callback belong to
 * its own guest. ARM system RAM and the temporary SRAM interval are
 * checked independently of the ASIC shared by all original color units. */
#ifdef PN_POWER_CX
#define PN_CM_SAVE_GLOBAL 0x1138da4cu
#define PN_POWER_CALLBACK 0x101070b8u
static inline int pn_power_product(uint32_t value) {return value==0x100u || value==0xf0u;}
#define PN_POWER_RAM 0x04000000u
#define PN_POWER_DMA_STATE 0x11366e30u /* synchronous guest transport */
#define PN_POWER_UNWIND 0x101073c8u
#define PN_POWER_CALLER 0x10105c70u
#else
#define PN_CM_SAVE_GLOBAL 0x113f724cu
#define PN_POWER_CALLBACK 0x101072e4u
static inline int pn_power_product(uint32_t value) {return value==0x110u || value==0x120u;}
#define PN_POWER_RAM 0x02000000u
#define PN_POWER_DMA_STATE 0xbc00001cu
#define PN_POWER_UNWIND 0x101075f4u
#define PN_POWER_CALLER 0x10105e9cu
#endif
#define PN_CM_POWER_WINDOW 0xa4001000u
#define PN_CM_POWER_WINDOW_BYTES 0x9f4u
#define PN_CM_POWER_ENTRY 0xa4001014u
struct pn_cm_power_memory {
    void *context;
    int (*read)(void *,uint32_t,void *,uint32_t);
    int (*write)(void *,uint32_t,const void *,uint32_t);
    /* Must clean copied data and synchronize the instruction view before entry. */
    int (*publish_code)(void *,uint32_t,uint32_t);
};
struct pn_cm_power_preconditions {
    /* ASIC 0x101 is shared with CX. The caller must independently establish
     * the qualified board product and physical RAM size from its platform
     * contract; the ASIC value alone never supplies those identities. */
    uint32_t asic,cpsr,ttbr,dma_enabled,lcd_control,product,ram_bytes;
};
struct pn_cm_power_borrowed {
    uint32_t state,backup,entry,bytes;
};
enum { PN_CM_POWER_OK=0,PN_CM_POWER_GUARD=-1,PN_CM_POWER_READ=-2,
       PN_CM_POWER_WRITE=-3,PN_CM_POWER_PUBLISH=-4,PN_CM_POWER_ROLLBACK=-5 };
/* No MMIO side effect or entry is performed here. The caller must establish a
 * complete CM PMU shutdown contract separately. On success the code is ready
 * in an already-saved window; native modern resume restores the whole window.
 * A copy/publish failure attempts exact rollback from the native DRAM backup.
 * Never enter the leaf unless return==OK and state==1. */
int pn_cm_power_borrow(const struct pn_cm_power_memory *,
    const struct pn_cm_power_preconditions *,struct pn_cm_power_borrowed *);
/* Abort after installation but before entry; restore the complete native
 * interval, verify it and synchronize instructions. Does not touch PMU. */
int pn_cm_power_release(const struct pn_cm_power_memory *,struct pn_cm_power_borrowed *);
#endif

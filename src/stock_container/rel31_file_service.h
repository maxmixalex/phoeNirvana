#ifndef PHOE_REL31_FILE_SERVICE_H
#define PHOE_REL31_FILE_SERVICE_H
#include "stock_container.h"

/* Offline OS3.1 component binding. The caller must verify the exact image
 * c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d.
 * The functions below do not retain an old kernel, relocate its code, or
 * supply a physical NAND stack. The fixture owns all REL state separately. */
#if defined(PN_STOCK31_SIGNATURE)
/* Explicit offline component selection from a full-image verified generated
 * header. This is not runtime platform detection or a physical backend port. */
#define PNSC_REL31_OPEN  PN_STOCK31_OPEN
#define PNSC_REL31_READ  PN_STOCK31_READ
#define PNSC_REL31_WRITE PN_STOCK31_WRITE
#define PNSC_REL31_SEEK  PN_STOCK31_SEEK
#define PNSC_REL31_FLUSH PN_STOCK31_FLUSH
#define PNSC_REL31_CLOSE PN_STOCK31_CLOSE
#define PNSC_REL31_MOUNT PN_STOCK31_MOUNT
#define PNSC_REL31_UNMOUNT PN_STOCK31_UNMOUNT
#else
#define PNSC_REL31_OPEN  0x10395630u
#define PNSC_REL31_READ  0x1039577cu
#define PNSC_REL31_WRITE 0x10395998u
#define PNSC_REL31_SEEK  0x10395c58u
#define PNSC_REL31_FLUSH 0x10396060u
#define PNSC_REL31_CLOSE 0x10396164u
#define PNSC_REL31_MOUNT 0x10394f60u
#define PNSC_REL31_UNMOUNT 0x10395004u
#endif

struct pnsc_rel31_owner {
    uint32_t epoch, active, phase;
    int32_t (*lower_sync)(void *);
    void *lower;
};

int32_t pnsc_rel31_configure(struct pnsc_api *, struct pnsc_rel31_owner *,
                           int32_t (*lower_sync)(void *), void *lower,
                           uint32_t epoch);
int32_t pnsc_rel31_lease(void *, uint32_t epoch);
int32_t pnsc_rel31_barrier(void *);
int32_t pnsc_rel31_flush_file(int32_t fd);
uint32_t pnsc_rel31_owner_bytes(void);
#endif

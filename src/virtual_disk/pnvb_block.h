#ifndef PHOENIRVANA_PNVB_BLOCK_H
#define PHOENIRVANA_PNVB_BLOCK_H
/* SI-2 offline component. No NAND, MMIO, USB, filesystem or device access.
 * A trusted integration layer owns the backend and serializes this device.
 * This component is not a containment monitor or a bootable image. */
#include <stdint.h>
#include <stddef.h>

#define PNVB_SECTOR_BYTES 2048u
#define PNVB_MAX_TRANSFER_SECTORS 4u
#define PNVB_READ 1u
#define PNVB_WRITE 2u
#define PNVB_SYNC 3u
#define PNVB_STATUS 4u

/* Zero means the whole bounded transfer completed. A failed write may have
 * persisted a prefix; it is never retried. SYNC must make all prior successful
 * writes durable, not merely enqueue them. READ/WRITE count is 1..4, and
 * SYNC/STATUS use lba=0, buffer=NULL, count=0. Host file offset=lba*2048. */
typedef int (*pnvb_transfer)(void *opaque, uint32_t operation, uint32_t lba,
                             void *buffer, uint32_t sector_count);
typedef struct {
    pnvb_transfer transfer;
    void *opaque;
    uint32_t sectors, buffer_lo, buffer_hi, poisoned;
    uint32_t reads, writes, syncs, statuses, discarded_sectors;
} pnvb_device;

enum pnvb_result {
    PNVB_OK = 0, PNVB_BAD_ARGUMENT = -3002,
    PNVB_NO_DISK = -3003, PNVB_IO_ERROR = -3035
};
int pnvb_init(pnvb_device *, pnvb_transfer, void *opaque, uint32_t sectors,
              uint32_t allowed_buffer_lo, uint32_t allowed_buffer_hi);
int pnvb_bind(pnvb_device *);
int pnvb_sync(pnvb_device *);
uint32_t pnvb_device_bytes(void);

/* Exact observed ARM AAPCS FX descriptor ABI (single logical device 0).
 * IO uses R0=handle, R1=LBA, R2=buffer, R3=count16, [SP]=read_flag.
 * The original fifth argument is 0 for WRITE, 1 for READ.
 * ioctl 0 returns six u32 fields: sectors, bytes/sector, sectors/track,
 * heads, cylinders, flags. 0x5101 checks availability; 0x5102 is an advisory
 * discard; 0x5103 is made a durability barrier. Stock 0x5103 was a no-op.
 * Discard validates the range but intentionally preserves bytes; REL must
 * not rely on discarded contents. No erase or format backend op exists. */
int pnvb_fx_open(uint16_t handle, const void *name, const void *init);
int pnvb_fx_close(uint16_t handle);
int pnvb_fx_io(uint16_t handle, uint32_t lba, void *buffer,
                uint16_t count, uint32_t read_flag);
int pnvb_fx_ioctl(uint16_t handle, uint16_t operation, void *argument);
int pnvb_fx_status(uint16_t handle);
/* Optional version-guarded offline integration repair for REL wrapper
 * 0x104e0d18: replace its BLX at 0x104e0d9c with BL to this trampoline.
 * The wrapper otherwise discards the block flush callback's return status.
 * The caller must verify exact original code bytes; not a general ABI. */
void pnvb_rel_flush_bridge(void);
#endif

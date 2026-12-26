#include "resident31.h"
#ifndef PNR_OUTER_SECTORS
#define PNR_OUTER_SECTORS 32768u
#endif
#ifndef PNR_STORAGE_SECTORS
#define PNR_STORAGE_SECTORS 15555u
#define PNR_STORAGE_UUID 0xa0,0xec,0x00,0x6b,0x9a,0x6d,0x4f,0xdc,0x9e,0xf1,0x23,0xff,0x19,0x2b,0x4b,0x23
#endif

/* Separate translation unit, compiled with -fno-lto. Consumers must read
 * the immutable configuration, not fold these standalone-verifier defaults.
 * The packer binds request_ptr/payload_ptr to linked gateway symbols, records
 * before/after page hashes and then seals the capsule. */
const struct pnr_config pnr_configuration
    __attribute__((section(".rodata.pnr_configuration"))) = {
    PNR_MAGIC,PNR_VERSION,PNR_SHARED_LO,PNR_SHARED_HI,PNR_OUTER_SECTORS,83,
    {{PNR_STORAGE_UUID},1,PNR_STORAGE_SECTORS},
    PNR_SHARED_LO + 0x3000u,PNR_SHARED_LO + 0x1000u
};

#ifndef PNR_DISK_PATH
#define PNR_DISK_PATH "A:\\phoe-os.pnsc"
#endif
_Static_assert(sizeof(PNR_DISK_PATH)<=128,"native disk path too long");
const char pnr_disk_path[128] __attribute__((aligned(4))) = PNR_DISK_PATH;

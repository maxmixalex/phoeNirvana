#ifndef PHOE_LAUNCHER_PREFLIGHT_H
#define PHOE_LAUNCHER_PREFLIGHT_H
/* SPDX-License-Identifier: MIT
 * Ordinary-file, read-only preflight. No NAND/MMIO, allocation or transition.
 */
#include <stdint.h>
#define PNL_SCRATCH_BYTES 4096u
#ifndef PNL_CONTAINER_SECTORS
#define PNL_CONTAINER_SECTORS 15555u
#endif
#if PNL_CONTAINER_SECTORS != 15555u && PNL_CONTAINER_SECTORS != 8192u && \
    PNL_CONTAINER_SECTORS != 16384u && PNL_CONTAINER_SECTORS != 24576u && \
    PNL_CONTAINER_SECTORS != 32768u
#error Unsupported offline Launcher geometry
#endif
#define PNL_CONTAINER_BYTES (22528u + 2048u * PNL_CONTAINER_SECTORS)
enum pnl_result {
    PNL_OK=0, PNL_ARGUMENT=-5201, PNL_OPEN=-5202, PNL_READ=-5203,
    PNL_HEADER=-5204, PNL_TRAILING=-5205, PNL_CLOSE=-5206,
    PNL_STOCK_HANDOFF_UNQUALIFIED=-5207
};
struct pnl_read_io {
    void *(*open)(void *,const char *);
    uint32_t (*read)(void *,void *,void *,uint32_t);
    int32_t (*error)(void *,void *);
    int32_t (*close)(void *,void *);
};
struct pnl_observation {
    uint32_t opened,close_attempted,close_succeeded,bytes_read,read_calls,header_valid,exact_length;
    int32_t result;
};
/* identity = UUID16,sectorsLE32,filebytesLE32,protocolLE32,reserved-zero32.
 * A good header is not a journal-recovery result or filesystem ownership.
 * At most the fixed expected file length plus one EOF byte is requested.
 */
int32_t pnl_check_existing(const struct pnl_read_io *,void *owner,
    void *scratch,uint32_t scratch_bytes,const uint8_t identity[32],
    struct pnl_observation *);
/* Compatibility signature for the unchanged legacy ordinary loader call.
 * Success cannot authorize transition: this candidate always rejects the
 * unqualified live-stock filesystem handoff after a successful read check.
 */
int pn_launcher_preflight(const char *,uint8_t *,uint32_t,const uint8_t [32]);
const char *pn_launcher_error(int);
#endif

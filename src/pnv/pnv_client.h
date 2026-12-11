#ifndef PHOENIRVANA_PNV_CLIENT_H
#define PHOENIRVANA_PNV_CLIENT_H
/* Transport-independent virtual NAND client. NO hardware/USB/MMIO access.
 * This object is not a bootable program or a physical containment monitor.
 * The transport must be provided by a separately reviewed integration layer.
 */
#include <stdint.h>
#include <stddef.h>

#define PNV_PAGE_BYTES 2112u
#define PNV_FRAME_BYTES 2192u
#define PNV_READ 1u
#define PNV_PROGRAM 2u
#define PNV_ERASE 3u
#define PNV_SYNC 4u
#define PNV_RESET 5u
#define PNV_STATUS 6u

typedef int (*pnv_transport)(void *opaque, const uint8_t *request,
                            uint32_t request_bytes, uint8_t *reply,
                            uint32_t reply_capacity, uint32_t *reply_bytes);

enum pnv_result {
    PNV_OK = 0,
    PNV_MEDIA_FAILURE = -1,
    PNV_OFFLINE = -2,
    PNV_INVALID = -3,
    PNV_PROTOCOL_FAILURE = -4,
    PNV_CLOSED = -5
};

typedef struct {
    pnv_transport transport;
    void *opaque;
    uint8_t ticket[16], image_id[16];
    uint32_t sequence, generation, pages, closed;
    uint8_t tx[PNV_FRAME_BYTES], rx[PNV_FRAME_BYTES];
} pnv_client;

int pnv_init(pnv_client *, pnv_transport, void *, const uint8_t ticket[16],
             const uint8_t image_id[16],
             uint32_t next_sequence, uint32_t durable_generation,
             uint32_t virtual_page_count);
int pnv_read(pnv_client *, uint32_t page, uint32_t column,
             void *data, uint32_t bytes);
int pnv_program(pnv_client *, uint32_t page, uint32_t column,
                const void *data, uint32_t bytes);
int pnv_erase(pnv_client *, uint32_t first_page);
int pnv_sync(pnv_client *);
int pnv_reset(pnv_client *);
int pnv_status(pnv_client *);
uint32_t pnv_crc32(const uint8_t *, uint32_t);

#endif

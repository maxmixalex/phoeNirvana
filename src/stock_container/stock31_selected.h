#ifndef PN_STOCK31_SELECTED_H
#define PN_STOCK31_SELECTED_H
#include <stdint.h>

/* Immutable per-image component binding. The host builder verifies the full
 * original image; these scalar checks do not replace that byte verification. */
int pn_stock31_matches(uint32_t signature, uint32_t product, uint32_t ram_bytes);
int32_t pn_stock31_open_readonly(uint32_t drive, const char *path);
int32_t pn_stock31_read(int32_t fd, void *data, uint32_t bytes);
int32_t pn_stock31_seek(int32_t fd, int32_t offset, uint32_t whence);
int32_t pn_stock31_close(int32_t fd);
extern const uint32_t pn_stock31_identity[3];
extern const uint32_t pn_stock31_entry_points[8];
#endif

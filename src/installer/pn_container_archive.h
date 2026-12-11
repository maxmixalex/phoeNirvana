#ifndef PHOE_CONTAINER_ARCHIVE_H
#define PHOE_CONTAINER_ARCHIVE_H
#include <stdint.h>
#define PNA_CURRENT "/phoe-os.pnsc"
enum pna_result { PNA_OK=0, PNA_ARGUMENT=-5920, PNA_CONFLICT=-5921,
                  PNA_RECORD=-5922, PNA_RENAME=-5923, PNA_VERIFY=-5924 };
struct pna_io {
    /* 0 absent, 1 exact allowed header/length and complete SHA/EOF/close,
     * negative on every other file or I/O error. */
    int32_t (*inspect)(void *,const char *,uint8_t sha256[32]);
    /* create=1 binds the supplied measured digest in a NEW private directory.
     * Existing records must match; create=0 only reads it into sha256.
     * Both paths verify actual no-overwrite rename behavior before success. */
    int32_t (*record)(void *,uint8_t sha256[32],uint32_t create);
    int32_t (*rename)(void *,const char *,const char *);
};
struct pna_report { uint32_t measured,record_verified,rename_attempted,
    current_present,archive_present; uint8_t sha256[32]; int32_t result; };
/* One reversible namespace move. Never copy over, truncate, unlink or replace.
 * restore=0 archives CURRENT, restore=1 moves the exact archive back only if
 * CURRENT is absent. An error can follow a completed rename; retry the whole
 * operation with fresh complete inspections. Power-loss durability and foreign
 * writer exclusion are not inferred from ordinary rename/close success. */
int32_t pna_move(const struct pna_io *,void *,const char *archive,uint32_t restore,
                 struct pna_report *);
#endif

/* SPDX-License-Identifier: MIT */
#ifndef PN_WARM_SEED_H
#define PN_WARM_SEED_H
#include "warm_state.h"
extern const uint8_t pn_warm_blob[] __attribute__((visibility("hidden")));
extern const uint8_t pn_warm_end[] __attribute__((visibility("hidden")));
extern const uint8_t pn_warm_reader_cm[] __attribute__((visibility("hidden")));
extern const uint8_t pn_warm_reader_cx[] __attribute__((visibility("hidden")));
static int pw_seed(uint8_t* dst, const struct pn_disk_progress* ui, const void* decoder,
                   unsigned decoder_size) {
    unsigned code = (unsigned)(pn_warm_end - pn_warm_blob);
    if (!ui->switch_choices || !code || code > 0x9000 || !decoder_size || decoder_size > PW_DECODER)
        return 0;
    __builtin_memset(dst, 0, PW_BYTES);
    __builtin_memcpy(dst, pn_warm_blob, code);
    __builtin_memcpy(dst + 0x9000, ui->cx ? pn_warm_reader_cx : pn_warm_reader_cm, 4096);
    __builtin_memcpy(dst + PW_CODE, decoder, decoder_size);
    /* PNOS body lengths are not aligned. Avoid an unaligned ARM word store. */
    uint32_t fields[] = {PW_SEED, ui->cx ? 1u : 2u, ui->instance_id, decoder_size};
    __builtin_memcpy(dst + PW_DATA, fields, sizeof fields);
    __builtin_memcpy(dst + PW_DATA + sizeof fields, ui->switch_choices,
                     sizeof(*ui->switch_choices));
    return 1;
}
#endif

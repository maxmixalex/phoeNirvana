/* Bounded compressed-image component. No device I/O or control transfer. */
#ifndef PN_COMPRESSED_H
#define PN_COMPRESSED_H
#include <stdint.h>
#define PNCP_HEADER_BYTES 128u
#define PNCP_INPUT_BASE 0x11900000u
#define PNCP_INPUT_END 0x12000000u
#define PNCP_OUTPUT_BASE 0x10000000u
#define PNCP_OUTPUT_END 0x11800000u
#define PNCP_DICT_BYTES 0x00800000u
#define PNCP_PROB_BYTES 16256u
#define PNCP_STACK_RESERVE 8192u
#define PNCP_MODEL_OFFSET 108u
#define PNCP_STACK_OFFSET 112u
#define PNCP_ENTRY_OFFSET 116u
#define PNCP_MIN_RAM_OFFSET 120u
enum pncp_result {
    PNCP_OK = 0,
    PNCP_ARGUMENT = 1,
    PNCP_HEADER = 2,
    PNCP_BOUNDS = 3,
    PNCP_PROPERTIES = 4,
    PNCP_INPUT_HASH = 5,
    PNCP_DECODE = 6,
    PNCP_OUTPUT_HASH = 7
};
/* Non-reentrant. src must be wholly within the dedicated input window;
 * dst must be PNCP_OUTPUT_BASE. No allocation except a fixed SRAM probability
 * workspace. On a decoding/output-integrity failure the bounded destination is
 * zeroed. Earlier rejections do not write the destination. Success is solely a
 * decoded-byte integrity result; callers must separately validate execution.
 */
int pncp_decode(const void* src, uint32_t src_bytes, void* dst, uint32_t dst_capacity);
uint32_t pncp_crc32(const void* src, uint32_t bytes);
/* Pass zero for the first block and the previous result thereafter. */
uint32_t pncp_crc32_extend(uint32_t crc, const void* src, uint32_t bytes);
#endif

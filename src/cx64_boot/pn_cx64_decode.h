/* Explicit 64MiB CX decoder layout; the default CM header is unchanged. */
#ifndef PN_CX64_DECODE_H
#define PN_CX64_DECODE_H
#include "pn_compressed.h"
#undef PNCP_INPUT_BASE
#undef PNCP_INPUT_END
#undef PNCP_OUTPUT_END
#define PNCP_INPUT_BASE 0x13000000u
#define PNCP_INPUT_END 0x14000000u
#define PNCP_OUTPUT_END 0x12800000u
_Static_assert(PNCP_OUTPUT_END < PNCP_INPUT_BASE, "CX decode windows overlap");
_Static_assert(PNCP_INPUT_END == 0x10000000u + 0x04000000u, "CX RAM end");
#endif

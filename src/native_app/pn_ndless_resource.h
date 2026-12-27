/* SPDX-License-Identifier: MIT
 * Explicit fixed read capability for the paired r2023 resource. No guest
 * path, directory enumeration, installation or source mutation is admitted. */
#ifndef PHOE_NDLESS_RESOURCE_H
#define PHOE_NDLESS_RESOURCE_H
#define PNND_AUTHORITY_VERSION 2u
#define PNND_READ_OPERATION 9u
#define PNND_RESOURCE_BYTES 206320u
/* A transient snapshot of the selected record, never a persistent cache.
 * The guest still checks the exact resource digest before installation. */
#define PNND_STAGE_ADDRESS 0x11500298u
#define PNND_STAGE_SIZE (PNND_STAGE_ADDRESS + PNND_RESOURCE_BYTES)
#if defined(PN_GUEST_CAS) && PN_GUEST_CAS == 0 && PN_GUEST_RAM_MIB == 64
/* The first-generation CX guest reserves this range before the disk gateway.
 * Its inactive image contains zeros here. Only a fresh fixed-path read may
 * populate it. The CM runtime supplies its own previously paired resource. */
#define PNND_CX_RESOURCE PNND_STAGE_ADDRESS
#if PNND_STAGE_SIZE + 4u > 0x11533000u || defined(PNND_EMBEDDED_ADDRESS)
#error "Invalid CX resource staging layout"
#endif
#endif
#define PNND_VERIFY_SPAN (16u * 1024u)
#define PNND_RESOURCE_NAME "ndless_resources.tns"
#define PNND_RESOURCE_SHA256 {0x31,0xfe,0x07,0x3d,0x9a,0xf6,0x3d,0xd2,\
 0x50,0x06,0xd0,0xe6,0x38,0xb5,0x16,0x0c,0x60,0x99,0xd2,0x89,\
 0x5b,0xff,0x1f,0xc0,0x3b,0x8c,0x10,0xb1,0x75,0x73,0x39,0x19}
#define PNND_PROTOCOL_MAGIC 0x52444e50u
#define PNND_PROTOCOL_WORDS 5u
#define PNND_PROTOCOL_VALUES {PNND_PROTOCOL_MAGIC,1u,PNND_AUTHORITY_VERSION,PNND_READ_OPERATION,1324u}
#endif

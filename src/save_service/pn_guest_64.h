/* SPDX-License-Identifier: MIT
 * Guest ABI for 6.4.0.74. Values are individual Ndless SDK symbols.
 * The host board and its stock OS never select this table.
 */
#ifndef PHOE_GUEST_64_H
#define PHOE_GUEST_64_H

#if defined(PN_GUEST_CAS) && PN_GUEST_CAS == 0
#define PNG_OS_WORD 0x10429ec0u
#define PNG_RESOURCE "\\phoe-os.tco2"
#define PNG_STAT 0x104935d0u
#define PNG_OPEN 0x10491bf8u
#define PNG_READ 0x10492dd0u
#define PNG_WRITE 0x10493b34u
#define PNG_CLOSE 0x10490c88u
#define PNG_RENAME 0x104931ecu
#define PNG_UNLINK 0x104938acu
#define PNG_ERRNO_ADDR 0x1048d0c0u
#define PNG_CURRENT_TASK 0x10428b38u
#define PNG_FFLUSH 0x10423150u
#define PNG_FCLOSE 0x1042301cu
#define PNG_FERROR 0x104230b8u
#define PNG_FWRITE 0x10423bd4u
#elif !defined(PN_GUEST_CAS) || PN_GUEST_CAS == 1
#define PNG_OS_WORD 0x1042aee0u
#define PNG_RESOURCE "\\phoe-os.tcc2"
#define PNG_STAT 0x104945f0u
#define PNG_OPEN 0x10492c18u
#define PNG_READ 0x10493df0u
#define PNG_WRITE 0x10494b54u
#define PNG_CLOSE 0x10491ca8u
#define PNG_RENAME 0x1049420cu
#define PNG_UNLINK 0x104948ccu
#define PNG_ERRNO_ADDR 0x1048e0e0u
#define PNG_CURRENT_TASK 0x10429b58u
#define PNG_FFLUSH 0x10424170u
#define PNG_FCLOSE 0x1042403cu
#define PNG_FERROR 0x104240d8u
#define PNG_FWRITE 0x10424bf4u
#else
#error "Choose a supported guest ABI"
#endif
#endif

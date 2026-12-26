#ifndef PHOE_RESIDENT_STOCK31_PLATFORM_H
#define PHOE_RESIDENT_STOCK31_PLATFORM_H
/* Default constants preserve the original CM resident. A generated, exact-image
 * selection must define every address; a partial or foreign selection fails.
 * Address selection alone never qualifies CX resident execution. */
#ifndef PNR_STOCK31_SELECTION
#define PNR_STOCK31_SELECTION 0x102dc6b0u
#define PNR31_CAPACITY 0x103731a4u
#define PNR31_GEOMETRY 0x1037e1fcu
#define PNR31_DISK_INFO 0x103731fcu
#define PNR31_SET_OPTION 0x1036f694u
#define PNR31_DEVICE_INIT 0x10370de4u
#define PNR31_FIM_CREATE 0x1037ab2cu
#define PNR31_FML_CREATE 0x1037c2c0u
#define PNR31_VBF_CREATE 0x10373f8cu
#define PNR31_VBF_DESTROY 0x103743e8u
#define PNR31_FML_DESTROY 0x1037c6d4u
#define PNR31_FIM_DESTROY 0x1037b094u
#define PNR31_NAND_SAMPLE 0x10388ec4u
#define PNR31_REL_READY 0x1039a38cu
#define PNR31_REL_RESOLVE 0x1039a3c8u
#define PNR31_REL_RELEASE 0x103b29c8u
#define PNR31_REL_FLUSH 0x10396060u
#define PNR31_FX_OP0 0x10370274u
#define PNR31_FX_OP1 0x1037031cu
#define PNR31_FX_OP2 0x103703f8u
#define PNR31_FX_OP3 0x103704f4u
#define PNR31_FX_OP4 0x103706d4u
#define PNR31_FX_DRIVER_SLOT 0x10bbeebcu
#define PNR31_FX_DESCRIPTOR 0x10bbeb9cu
#define PNR31_FX_REGISTRY 0x10bbed54u
#define PNR31_FX_MOUNT 0x10bbe804u
#define PNR31_NTM_INTERFACE 0x10b22d38u
#define PNR31_VBF_SLOT 0x10b22ca8u
#define PNR31_VBF_AUX_SLOT 0x10b22cccu
#define PNR31_FIM_SLOT 0x10b22cecu
#define PNR31_FML_SLOT 0x10b22cf0u
#define PNR31_FML_AUX_SLOT 0x10b22d10u
#define PNR31_FML_COUNT_SLOT 0x10b22d14u
#define PNR31_FML_CURRENT_SLOT 0x10b22d18u
#define PNR31_FIM_CALLBACK 0x10aaec34u
#define PNR31_CONTROLLER 0x8fff1000u
#define PNR31_APERTURE 0x81000000u
#elif PNR_STOCK31_SELECTION != 0x102f0a10u && PNR_STOCK31_SELECTION != 0x103b1860u
#error Unsupported_original_stock31_physical_selection
#endif
#ifndef PNR31_CAPACITY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_GEOMETRY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_DISK_INFO
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_SET_OPTION
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_DEVICE_INIT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FIM_CREATE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_CREATE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_VBF_CREATE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_VBF_DESTROY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_DESTROY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FIM_DESTROY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_NAND_SAMPLE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_REL_READY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_REL_RESOLVE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_REL_RELEASE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_REL_FLUSH
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_OP0
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_OP1
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_OP2
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_OP3
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_OP4
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_DRIVER_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_DESCRIPTOR
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_REGISTRY
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FX_MOUNT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_NTM_INTERFACE
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_VBF_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_VBF_AUX_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FIM_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_AUX_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_COUNT_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FML_CURRENT_SLOT
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_FIM_CALLBACK
#error Incomplete_original_stock31_physical_selection
#endif
#ifndef PNR31_CONTROLLER
#error Incomplete_original_stock31_physical_selection
#endif
/* PL350 raw_int_status0 (bit 5) reports a new event. An AXI read can
 * acknowledge it before the filesystem sees a completed transfer. Only
 * check the controller power state here. The transfer result and NAND
 * STATUS, at the relevant barrier, establish actual completion. */
#if PNR_STOCK31_SELECTION == 0x102dc6b0u || PNR_STOCK31_SELECTION == 0x103b1860u
#define PNR31_CONTROLLER_ACTIVE(value) (!((value) & 1u))
#else
#define PNR31_CONTROLLER_ACTIVE(value) (((value) & 0x20u) != 0)
#endif
#ifndef PNR31_APERTURE
#error Incomplete_original_stock31_physical_selection
#endif
#endif

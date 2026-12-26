/* Exact platform selection. Default CM constants preserve its existing code. */
#ifndef PN_LIVE_PLATFORM_H
#define PN_LIVE_PLATFORM_H
#if !defined(PNL_STOCK_SELECTION) || PNL_STOCK_SELECTION == 0x102dc6b0u
#define RAM_BASE 0x10000000u
#define RAM_END 0x12000000u
#define IDENTITY_END 0x11e00000u
#define TTBR 0x10afc000u
#define CURRENT 0x10b89b34u
#define EXECUTE 0x10b89b3cu
#define PROTECT 0x10b8a02cu
#define DRIVERS 0x10bbe2b4u
#define MOUNTS 0x10bbe804u
#define LOCKS 0x10bbe994u
#define FILES 0x10bbead8u
#define DEVICE 0x10bbebc8u
#define TABLE_SLOT 0x10b22dc4u
#define LIST_MUTEX 0x10b22ec8u
#define SERIAL_MUTEX 0x10b22eccu
#define DRIVE_HEAD 0x10b22ed0u
#define SPECIAL_DRIVE 0x10b22ed4u

#define PNL_NATIVE_PREEMPTION 0x10271dd4u
#define PNL_NATIVE_UNMOUNT 0x1036c0b8u
#define PNL_NATIVE_MOUNT 0x1036c4acu
#define PNL_REL_OPS {0x10394e78,0x10394f60,0x10395004,0x103950d0,0x10395630,0x1039577c,0x10395998,0x10395c58,0x10396164,0x10396968,0x103972c0,0x10397130,0x10396fa8,0x10395e88,0x10396060,0x10396518,0x103966e0,0x103963dc,0x10396a1c,0x10396c88,0x10396e34,0x10395294,0x10395150,0x10395410,0x10397678,0x103978a4,0x10397908}
#define PNL_DEVICE_OPS {0x10370274,0x1037031c,0x103703f8,0x103704f4,0x103706d4}
#elif PNL_STOCK_SELECTION == 0x102f0a10u || PNL_STOCK_SELECTION == 0x103b1860u
#if !defined(PNL_CX_EXACT_ABI) || !defined(PNL_REL_OPS) || !defined(PNL_DEVICE_OPS)
#error "CX live guard requires the independently generated exact-image ABI"
#endif
#else
#error "Unqualified live native platform"
#endif
#endif

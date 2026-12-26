/* SPDX-License-Identifier: MIT
 * Native guest UI and file browser calls on CX II 6.4.0.74.
 * Both stock Settings builders use create(text, command, callback, flags),
 * enable(item, 1), then append(menu, item). The SDK label PopupMenu_add
 * refers to different operations across the two editions.
 */
#ifndef PHOE_GUEST_UI64_H
#define PHOE_GUEST_UI64_H

#if defined(PN_GUEST_CAS) && PN_GUEST_CAS == 0
#define PNGUI_LANGUAGE 0x10061ffcu
#define PNGUI_CONFIRM 0x10040f34u
#define PNGUI_CURRENT_DOCUMENT 0x1004b5dcu
#define PNGUI_CLOSE_DOCUMENT 0x10028574u
#define PNGUI_MENU_ENABLE 0x1025e008u
#define PNGUI_MENU_APPEND 0x1025e0b0u
#define PNGUI_BROWSER_SELECTED 0x105fa3ecu
#define PNGUI_BROWSER_PARENT_PATH 0x10323990u
#define PNGUI_BROWSER_REFRESH 0x1030ef10u
#define PNGUI_BROWSER_MENU 0x105fb2c0u
#define PNGUI_LOG_MASK 0x100adc64u
#define PNGUI_LOG_LEVEL 0x100adc34u
#define PNGUI_HOME_ENTER 0x1002df90u
#define PNGUI_SETTINGS 0x109d9b0cu
#define PNGUI_DISK_OPEN 0x104ca0d4u
#define PNGUI_DISK_READ 0x104ca220u
#define PNGUI_DISK_WRITE 0x104ca43cu
#define PNGUI_DISK_SEEK 0x104ca6fcu
#define PNGUI_DISK_CLOSE 0x104cac08u
#define PNGUI_DISK_UNLINK 0x104cb40cu
#define PNGUI_DISK_ATTRIBUTES 0x104cba4cu
#define PNGUI_DISK_FLUSH 0x104cab04u
#define PNGUI_DISK_MKDIR 0x104cafbcu
#define PNGUI_DISK_RMDIR 0x104cb184u
#define PNGUI_DISK_RENAME 0x104cae80u
#define PNGUI_DISK_SPACE 0x104c9eb4u
#define PNGUI_MENU_CREATE 0x1025e0ccu
#define PNGUI_APP_ROOT 0x113676ccu
#define PNGUI_BROWSER_VTABLE 0x10b22990u
#elif !defined(PN_GUEST_CAS) || PN_GUEST_CAS == 1
#define PNGUI_LANGUAGE 0x10061c3cu
#define PNGUI_CONFIRM 0x10041044u
#define PNGUI_CURRENT_DOCUMENT 0x1004b704u
#define PNGUI_CLOSE_DOCUMENT 0x10028684u
#define PNGUI_MENU_ENABLE 0x1025ea14u
#define PNGUI_MENU_APPEND 0x1025eabcu
#define PNGUI_BROWSER_SELECTED 0x105fb58cu
#define PNGUI_BROWSER_PARENT_PATH 0x103249b0u
#define PNGUI_BROWSER_REFRESH 0x1030feb0u
#define PNGUI_BROWSER_MENU 0x105fc460u
#define PNGUI_LOG_MASK 0x100ad8a8u
#define PNGUI_LOG_LEVEL 0x100ad878u
#define PNGUI_HOME_ENTER 0x1002e0a0u
#define PNGUI_SETTINGS 0x10a418b0u
#define PNGUI_DISK_OPEN 0x104cb0f4u
#define PNGUI_DISK_READ 0x104cb240u
#define PNGUI_DISK_WRITE 0x104cb45cu
#define PNGUI_DISK_SEEK 0x104cb71cu
#define PNGUI_DISK_CLOSE 0x104cbc28u
#define PNGUI_DISK_UNLINK 0x104cc42cu
#define PNGUI_DISK_ATTRIBUTES 0x104cca6cu
#define PNGUI_DISK_FLUSH 0x104cbb24u
#define PNGUI_DISK_MKDIR 0x104cbfdcu
#define PNGUI_DISK_RMDIR 0x104cc1a4u
#define PNGUI_DISK_RENAME 0x104cbea0u
#define PNGUI_DISK_SPACE 0x104caed4u
#define PNGUI_MENU_CREATE 0x1025ead8u
#define PNGUI_APP_ROOT 0x113d0eccu
#define PNGUI_BROWSER_VTABLE 0x10b8b3e4u
#else
#error "Choose a supported guest ABI"
#endif
#endif

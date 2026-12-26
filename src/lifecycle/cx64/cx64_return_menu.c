/* SPDX-License-Identifier: MIT
 * Exact CX64 native Settings adapter. The menu and dialogs use the original
 * UI engine. The linked CX backend requests stock restart only after both
 * filesystems have closed. The detached UI object cannot request a reset.
 */
#include "../../save_service/pn_guest_ui64.h"
#include "../../save_service/pn_guest_64.h"
#include <stdint.h>
#include "native_return.h"
#include "cx64_fs_sync.h"
#include "cx64_log_pause.h"
#ifndef PNRET_SYNC_PROBE
#define PNRET_SYNC_PROBE 0
#endif
#ifndef PNRET_LOG_PROBE
#define PNRET_LOG_PROBE 0
#endif
#ifndef PNRET_INNER_PROBE
#define PNRET_INNER_PROBE 0
#endif

#define FN(type, address) ((type)(uintptr_t)(address))
#define PNRET_COMMAND 0x34u
#define PNRET_UNQUALIFIED (-5490)

extern void* pnret_original_settings(void);
struct pnret_receipt pnret_cx64_receipt;
uint32_t pnret_cx64_menu_builds, pnret_cx64_activations;
int32_t pnret_cx64_dialog_result, pnret_cx64_close_result;
/* A named immutable status, not a permission bit changed by the model. */
const uint32_t pnret_cx64_backend_qualified = 0;
const uint32_t pnret_cx64_sync_probe = PNRET_SYNC_PROBE;
const uint32_t pnret_cx64_log_probe = PNRET_LOG_PROBE;
const uint32_t pnret_cx64_inner_probe_enabled = PNRET_INNER_PROBE;
struct pnfs_cx64_receipt pnret_cx64_sync_receipt;
#if PNRET_LOG_PROBE
struct pnlog_cx64_receipt pnret_cx64_log_receipt;
#endif

#ifdef PN_CX_UI_PAGE
#include "../cm24_settings.h"
#else
static const uint16_t label_en[] = u"Return to Original OS...";
static const uint16_t label_zh[] = u"返回原厂系统...";
static const uint16_t title_en[] = u"Return to Original OS";
static const uint16_t title_zh[] = u"返回原厂系统";
static const uint16_t confirm_en[] = u"Return to the original system?";
static const uint16_t confirm_zh[] = u"是否返回原厂系统？";
static const uint16_t unavailable_en[] =
    u"Return is unavailable. The system has not been restarted.";
static const uint16_t unavailable_zh[] = u"目前无法返回。系统未重启。";

static int chinese(void) {
    const char* language = FN(const char* (*)(void), PNGUI_LANGUAGE)();
    return language && language[0] == 'z' && language[1] == 'h';
}

#endif
static const char dialog_id[] = "DLG PHOE - Return Original";
int32_t pnret_cx64_confirm(void* parent) {
    const uint32_t config[2] = {(uint32_t)(uintptr_t)dialog_id, 0};
#ifdef PN_CX_UI_PAGE
    int32_t result =
        FN(int32_t (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*),
           PNGUI_CONFIRM)(parent, pnui_name, PNUI_STRING(localized()->question), config);
#else
    int zh = chinese();
    int32_t result =
        FN(int32_t (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*),
           PNGUI_CONFIRM)(parent, zh ? title_zh : title_en, zh ? confirm_zh : confirm_en, config);
#endif
    pnret_cx64_dialog_result = result;
    /* Original factory-default confirmation compares exactly 0x13ef.
     * This dialog renders OK/Cancel; Esc and Cancel preserve runtime/docs. */
    return result == 0x13ef;
}

int32_t pnret_cx64_close_documents(void* unused) {
    typedef void* (*document_fn)(void);
    document_fn current = FN(document_fn, PNGUI_CURRENT_DOCUMENT);
    (void)unused;
    void* before = current();
    if (!before)
        return 0;
    /* This is the original Ctrl+W controller, including its dirty-document
     * Yes/No/Cancel dialog, native Save As, writer error handling and close.
     * Its return value is not Boolean; verify actual current-document state.
     */
    pnret_cx64_close_result = FN(int32_t (*)(void), PNGUI_CLOSE_DOCUMENT)();
    void* after = current();
    if (!after)
        return 0;
    return after == before ? 1 : PNRET_DOCUMENT_FAILED;
}

#ifndef PN_CX_UI_PAGE
static void unavailable(void* parent) {
    const uint32_t config[2] = {(uint32_t)(uintptr_t)dialog_id, 0};
    int zh = chinese();
    FN(void (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*), PNG_SHOW_DIALOG_BOX2)(
        parent, zh ? title_zh : title_en, zh ? unavailable_zh : unavailable_en, config);
}

#endif
void pnret_cx64_activate(void* parent, uint32_t command, uint32_t event) {
    /* Focus and hover use this callback too; they must never request exit. */
    if (event != 0x14c0bu && event != 0x14c0du)
        return;
    if (pnret_cx64_receipt.state != PNRET_IDLE)
        return;
#ifdef PN_CX_UI_PAGE
    if (command == PNUI_MORE) {
        pnui_show(parent);
        return;
    }
#endif
    if (command != PNRET_COMMAND)
        return;
    ++pnret_cx64_activations;
    if (!pnret_cx64_receipt.magic && pnret_initialize(&pnret_cx64_receipt))
        return;
    pnret_cx64_receipt.state = PNRET_CONFIRMING;
    int32_t confirmed = pnret_cx64_confirm(parent);
    pnret_cx64_receipt.state = PNRET_IDLE;
    if (!confirmed)
        return;
    /* Explicit offline-model diagnostic variant. This calls the shared native
     * namespace barrier from an ordinary UI task, but never advances shutdown
     * or destroys an open document. Its result is independently observed. */
    if (pnret_cx64_sync_probe) {
        pnret_cx64_receipt.native_result = pnfs_cx64_sync(&pnret_cx64_sync_receipt);
    }
#if PNRET_INNER_PROBE
    pnret_cx64_receipt.state = PNRET_DOCUMENTS;
    if (pnret_cx64_close_documents(parent)) {
        pnret_cx64_receipt.state = PNRET_IDLE;
        return;
    }
#ifdef PN_CX_NEST_ENTRY
    /* Return transfers run after the unsaved-document dialog. Nest owns a
     * reversible pause and resumes the logger before asking about a conflict. */
    if (FN(int (*)(void*, uint32_t), PN_CX_NEST_ENTRY)(parent, 3)) {
        pnret_cx64_receipt.state = PNRET_IDLE;
        return;
    }
#endif
    pnret_cx64_receipt.state = PNRET_QUIESCING;
    /* The device backend and the two model-only variants share the dialog. */
#if defined(PNRET_LINKED_STORAGE)
    extern void pn_cx_menu_detach(void);
    pn_cx_menu_detach();
#elif defined(PNRET_LINKED_INNER)
    extern void pnret_cx64_inner_probe(void);
    pnret_cx64_inner_probe();
#else
    FN(void (*)(void), 0x12224000)();
#endif
    for (;;)
        __asm__ volatile("nop");
#elif PNRET_LOG_PROBE
    pnret_cx64_receipt.native_result = pnlog_cx64_pause(&pnret_cx64_log_receipt);
    if (!pnret_cx64_receipt.native_result)
        pnret_cx64_receipt.native_result = pnlog_cx64_resume(&pnret_cx64_log_receipt);
#endif
    /* Missing shutdown admission is detected before closing a live document.
     * Even the sync diagnostic never unmounts, closes the outer storage or
     * restarts. The lifecycle engine is separately testable.
     */
#ifndef PN_CX_UI_PAGE
    pnret_cx64_receipt.result = PNRET_UNQUALIFIED;
    unavailable(parent);
#endif
}

void* pnret_cx64_settings(void) {
#ifdef PN_CX_NEST_ENTRY
    /* Review queued notices only from a normal UI callback. */
    FN(int (*)(void*, uint32_t), PN_CX_NEST_ENTRY)(0, 4);
#endif
    void* menu = pnret_original_settings();
    if (!menu)
        return menu;
#ifdef PN_CX_UI_PAGE
    if (PNUI->magic != 0x49554e50u || PNUI->version != 2)
        return menu;
    const struct pnui_text* t = localized();
    const uint16_t* captions[] = {PNUI_STRING(t->label), PNUI_STRING(t->about)};
#else
    const uint16_t* captions[] = {chinese() ? label_zh : label_en};
#endif
    for (unsigned i = 0; i < sizeof(captions) / sizeof(captions[0]); i++) {
        void* item = FN(void* (*)(const uint16_t*, uint32_t, void*, uint32_t), PNGUI_MENU_CREATE)(
            captions[i], PNRET_COMMAND + i, (void*)pnret_cx64_activate, 0);
        if (!item)
            break;
        FN(void (*)(void*, uint32_t), PNGUI_MENU_ENABLE)(item, 1);
        FN(void (*)(void*, void*), PNGUI_MENU_APPEND)(menu, item);
        if (!i)
            ++pnret_cx64_menu_builds;
    }
    return menu;
}

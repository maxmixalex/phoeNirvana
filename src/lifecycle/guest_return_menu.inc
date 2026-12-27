/* SPDX-License-Identifier: MIT
 * Native Settings commands, confirmation, document close and Nest.
 * The linked backend owns the transition from the last dialog to detach.
 */
#include "../save_service/pn_guest_ui64.h"
#include "../save_service/pn_guest_64.h"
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
struct pnret_receipt PNRET(receipt);
uint32_t PNRET(menu_builds), PNRET(activations);
int32_t PNRET(dialog_result), PNRET(close_result);
/* A named immutable status, not a permission bit changed by the model. */
const uint32_t PNRET(backend_qualified) = 0;
#ifdef PNRET_MODULE_METADATA
#ifdef PNRET_MENU_NEST
const uint32_t pnret_cm24_nest_enabled = 1;
#else
const uint32_t pnret_cm24_nest_enabled = 0;
#endif
#endif
const uint32_t PNRET(sync_probe) = PNRET_SYNC_PROBE;
const uint32_t PNRET(log_probe) = PNRET_LOG_PROBE;
const uint32_t PNRET(inner_probe_enabled) = PNRET_INNER_PROBE;
struct PNFS(receipt) PNRET(sync_receipt);
#if PNRET_LOG_PROBE
struct PNLOG(receipt) PNRET(log_receipt);
#endif

#ifdef PNRET_MODULE_METADATA
static const char dialog_id[] = "DLG PHOE - Return Original";
#endif
#ifdef PNRET_PRODUCT_UI
#include "cm24_settings.h"
#ifdef PNRET_MODULE_METADATA
const uint32_t pnret_settings_page = 0x11716000u;
#endif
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
#ifndef PNRET_MODULE_METADATA
static const char dialog_id[] = "DLG PHOE - Return Original";
#endif
int32_t PNRET(confirm)(void* parent) {
    const uint32_t config[2] = {(uint32_t)(uintptr_t)dialog_id, 0};
#ifdef PNRET_PRODUCT_UI
    int32_t result =
        FN(int32_t (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*),
           PNGUI_CONFIRM)(parent, pnui_name, PNUI_STRING(localized()->question), config);
#else
    int zh = chinese();
    int32_t result =
        FN(int32_t (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*),
           PNGUI_CONFIRM)(parent, zh ? title_zh : title_en, zh ? confirm_zh : confirm_en, config);
#endif
    PNRET(dialog_result) = result;
    /* Original factory-default confirmation compares exactly 0x13ef.
     * This dialog renders OK/Cancel; Esc and Cancel preserve runtime/docs. */
    return result == 0x13ef;
}

int32_t PNRET(close_documents)(void* unused) {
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
    PNRET(close_result) = FN(int32_t (*)(void), PNGUI_CLOSE_DOCUMENT)();
    void* after = current();
    if (!after)
        return 0;
    return after == before ? 1 : PNRET_DOCUMENT_FAILED;
}

#ifndef PNRET_PRODUCT_UI
static void unavailable(void* parent) {
    const uint32_t config[2] = {(uint32_t)(uintptr_t)dialog_id, 0};
    int zh = chinese();
    FN(void (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*), PNG_SHOW_DIALOG_BOX2)(
        parent, zh ? title_zh : title_en, zh ? unavailable_zh : unavailable_en, config);
}

#endif
void PNRET(activate)(void* parent, uint32_t command, uint32_t event) {
    /* Focus and hover use this callback too; they must never request exit. */
    if (event != 0x14c0bu && event != 0x14c0du)
        return;
    if (PNRET(receipt).state != PNRET_IDLE)
        return;
#ifdef PNRET_PRODUCT_UI
    if (command == PNUI_MORE) {
        pnui_show(parent);
        return;
    }
#endif
    if (command != PNRET_COMMAND)
        return;
    ++PNRET(activations);
    if (!PNRET(receipt).magic && pnret_initialize(&PNRET(receipt)))
        return;
    PNRET(receipt).state = PNRET_CONFIRMING;
    int32_t confirmed = PNRET(confirm)(parent);
    PNRET(receipt).state = PNRET_IDLE;
    if (!confirmed)
        return;
    /* Explicit offline-model diagnostic variant. This calls the shared native
     * namespace barrier from an ordinary UI task, but never advances shutdown
     * or destroys an open document. Its result is independently observed. */
    if (PNRET(sync_probe)) {
        PNRET(receipt).native_result = PNFS(sync)(&PNRET(sync_receipt));
    }
#if PNRET_INNER_PROBE
#ifdef PNRET_TRACK_CLOSE
    PNRET(receipt).state = PNRET_DOCUMENTS;
#endif
    if (PNRET(close_documents)(parent)) {
#ifdef PNRET_TRACK_CLOSE
        PNRET(receipt).state = PNRET_IDLE;
#endif
        return;
    }
#ifdef PNRET_MENU_NEST
    /* Return transfers run after the unsaved-document dialog. Nest owns a
     * reversible pause and resumes the logger before asking about a conflict. */
    if (FN(int (*)(void*, uint32_t), PNRET_MENU_NEST)(parent, 3)) {
#ifdef PNRET_TRACK_CLOSE
        PNRET(receipt).state = PNRET_IDLE;
#endif
        return;
    }
#endif
#ifdef PNRET_TRACK_CLOSE
    PNRET(receipt).state = PNRET_QUIESCING;
#endif
    /* The device backend and the two model-only variants share the dialog. */
#if defined(PNRET_LINKED_STORAGE)
    extern void pn_cx_menu_detach(void);
    pn_cx_menu_detach();
#elif defined(PNRET_LINKED_INNER)
    extern void PNRET(inner_probe)(void);
    PNRET(inner_probe)();
#else
    FN(void (*)(void), PNRET_INNER_ENTRY)();
#endif
    for (;;)
        __asm__ volatile("nop");
#elif PNRET_LOG_PROBE
    PNRET(receipt).native_result = PNLOG(pause)(&PNRET(log_receipt));
    if (!PNRET(receipt).native_result)
        PNRET(receipt).native_result = PNLOG(resume)(&PNRET(log_receipt));
#endif
    /* Missing shutdown admission is detected before closing a live document.
     * Even the sync diagnostic never unmounts, closes the outer storage or
     * restarts. The lifecycle engine is separately testable.
     */
#ifndef PNRET_PRODUCT_UI
    PNRET(receipt).result = PNRET_UNQUALIFIED;
    unavailable(parent);
#endif
}

void* PNRET(settings)(void) {
#ifdef PNRET_MENU_NEST
    /* Review queued notices only from a normal UI callback. */
    FN(int (*)(void*, uint32_t), PNRET_MENU_NEST)(0, 4);
#endif
    void* menu = pnret_original_settings();
    if (!menu)
        return menu;
#ifdef PNRET_PRODUCT_UI
    if (PNUI->magic != 0x49554e50u || PNUI->version != 2)
        return menu;
    const struct pnui_text* t = localized();
#ifndef PNRET_COMPACT_MENU
    const uint16_t* captions[] = {PNUI_STRING(t->label), PNUI_STRING(t->about)};
#endif
#else
    const uint16_t* captions[] = {chinese() ? label_zh : label_en};
#endif
#if defined(PNRET_PRODUCT_UI) && defined(PNRET_COMPACT_MENU)
    /* CM fits the complete controller into a single 4 KiB page. Walk
     * the string table directly instead of materializing a pointer array. */
    for (unsigned command = PNRET_COMMAND; command <= PNUI_MORE; ++command)
#else
    for (unsigned i = 0; i < sizeof(captions) / sizeof(*captions); i++)
#endif
    {
#if defined(PNRET_PRODUCT_UI) && defined(PNRET_COMPACT_MENU)
        const uint16_t* caption = PNUI_STRING(command == PNRET_COMMAND ? t->label : t->about);
        const unsigned i = command - PNRET_COMMAND;
#else
        const uint16_t* caption = captions[i];
        const unsigned command = PNRET_COMMAND + i;
#endif
        void* item = FN(void* (*)(const uint16_t*, uint32_t, void*, uint32_t),
                        PNGUI_MENU_CREATE)(caption, command, (void*)PNRET(activate), 0);
        if (!item)
            break;
        FN(void (*)(void*, uint32_t), PNGUI_MENU_ENABLE)(item, 1);
        FN(void (*)(void*, void*), PNGUI_MENU_APPEND)(menu, item);
        if (!i)
            ++PNRET(menu_builds);
    }
    return menu;
}

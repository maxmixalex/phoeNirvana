/* SPDX-License-Identifier: MIT
 * Exact CM24 native Settings adapter. The menu and dialogs use the original
 * UI engine. No restart is admitted until a complete native shutdown backend
 * is qualified; the initial module deliberately leaves that backend absent.
 */
#include <stdint.h>
#include "native_return.h"
#include "cm24_fs_sync.h"
#include "cm24_log_pause.h"
#ifndef PNRET_SYNC_PROBE
#define PNRET_SYNC_PROBE 0
#endif
#ifndef PNRET_LOG_PROBE
#define PNRET_LOG_PROBE 0
#endif
#ifndef PNRET_INNER_PROBE
#define PNRET_INNER_PROBE 0
#endif

#define FN(type,address) ((type)(uintptr_t)(address))
#define PNRET_COMMAND 0x34u
#define PNRET_UNQUALIFIED (-5490)

extern void *pnret_original_settings(void);
struct pnret_receipt pnret_cm24_receipt;
uint32_t pnret_cm24_menu_builds, pnret_cm24_activations;
int32_t pnret_cm24_dialog_result, pnret_cm24_close_result;
/* A named immutable status, not a permission bit changed by the model. */
const uint32_t pnret_cm24_backend_qualified = 0;
#ifdef PN_NEST_RUNTIME
const uint32_t pnret_cm24_nest_enabled = 1;
#else
const uint32_t pnret_cm24_nest_enabled = 0;
#endif
const uint32_t pnret_cm24_sync_probe = PNRET_SYNC_PROBE;
const uint32_t pnret_cm24_log_probe = PNRET_LOG_PROBE;
const uint32_t pnret_cm24_inner_probe_enabled = PNRET_INNER_PROBE;
struct pnfs_cm24_receipt pnret_cm24_sync_receipt;
#if PNRET_LOG_PROBE
struct pnlog_cm24_receipt pnret_cm24_log_receipt;
#endif

static const uint16_t label_en[] = u"Return to Original OS...";
static const uint16_t label_zh[] = u"返回原厂系统...";
static const uint16_t title_en[] = u"Return to Original OS";
static const uint16_t title_zh[] = u"返回原厂系统";
static const uint16_t confirm_en[] = u"Return to the original system?";
static const uint16_t confirm_zh[] = u"是否返回原厂系统？";
static const uint16_t unavailable_en[] = u"Return is unavailable. The system has not been restarted.";
static const uint16_t unavailable_zh[] = u"目前无法返回。系统未重启。";
static const char dialog_id[] = "DLG PHOE - Return Original";

static int chinese(void) {
    const char *language=FN(const char *(*)(void),0x10061c3c)();
    return language && language[0]=='z' && language[1]=='h';
}

int32_t pnret_cm24_confirm(void *parent) {
    const uint32_t config[2]={(uint32_t)(uintptr_t)dialog_id,0};
    int zh=chinese();
    int32_t result=FN(int32_t (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),
        0x10041044)(parent,zh?title_zh:title_en,zh?confirm_zh:confirm_en,config);
    pnret_cm24_dialog_result=result;
    /* Original factory-default confirmation compares exactly 0x13ef.
     * This dialog renders OK/Cancel; Esc and Cancel preserve runtime/docs. */
    return result==0x13ef;
}

int32_t pnret_cm24_close_documents(void *unused) {
    typedef void *(*document_fn)(void);
    document_fn current=FN(document_fn,0x1004b704);
    (void)unused;
    void *before=current();
    if(!before) return 0;
    /* This is the original Ctrl+W controller, including its dirty-document
     * Yes/No/Cancel dialog, native Save As, writer error handling and close.
     * Its return value is not Boolean; verify actual current-document state.
     */
    pnret_cm24_close_result=FN(int32_t (*)(void),0x10028684)();
    void *after=current();
    if(!after) return 0;
    return after==before?1:PNRET_DOCUMENT_FAILED;
}

static void unavailable(void *parent) {
    const uint32_t config[2]={(uint32_t)(uintptr_t)dialog_id,0};
    int zh=chinese();
    FN(void (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),0x10041648)
        (parent,zh?title_zh:title_en,zh?unavailable_zh:unavailable_en,config);
}

void pnret_cm24_activate(void *parent,uint32_t command,uint32_t event) {
    /* Focus and hover use this callback too; they must never request exit. */
    if(command!=PNRET_COMMAND || (event!=0x14c0bu && event!=0x14c0du)) return;
    if(pnret_cm24_receipt.state!=PNRET_IDLE) return;
    ++pnret_cm24_activations;
    if(!pnret_cm24_receipt.magic && pnret_initialize(&pnret_cm24_receipt)) return;
    pnret_cm24_receipt.state=PNRET_CONFIRMING;
    int32_t confirmed=pnret_cm24_confirm(parent);
    pnret_cm24_receipt.state=PNRET_IDLE;
    if(!confirmed) return;
    /* Explicit offline-model diagnostic variant. This calls the shared native
     * namespace barrier from an ordinary UI task, but never advances shutdown
     * or destroys an open document. Its result is independently observed. */
    if(pnret_cm24_sync_probe) {
        pnret_cm24_receipt.native_result=pnfs_cm24_sync(&pnret_cm24_sync_receipt);
    }
#if PNRET_INNER_PROBE
    if(pnret_cm24_close_documents(parent)) return;
#ifdef PN_NEST_RUNTIME
    /* Nest owns a separate reversible lease and shows its report only after
     * releasing that lease. Every source remains in place on this backend. */
    if(FN(int32_t (*)(void *,uint32_t),0x116fe000u)(parent,3))return;
#endif
    /* The paired separately bounded backend performs no restart. Its normal
     * success/failure endpoints stop for independent model inspection. */
    FN(void (*)(void),0x116ca000)();
    for(;;)__asm__ volatile("nop");
#elif PNRET_LOG_PROBE
    pnret_cm24_receipt.native_result=pnlog_cm24_pause(&pnret_cm24_log_receipt);
    if(!pnret_cm24_receipt.native_result)
        pnret_cm24_receipt.native_result=pnlog_cm24_resume(&pnret_cm24_log_receipt);
#endif
    /* Missing shutdown admission is detected before closing a live document.
     * Even the sync diagnostic never unmounts, closes the outer storage or
     * restarts. The lifecycle engine is separately testable.
     */
    pnret_cm24_receipt.result=PNRET_UNQUALIFIED;
    unavailable(parent);
}

void *pnret_cm24_settings(void) {
#ifdef PN_NEST_RUNTIME
    /* The ordinary Settings UI is a safe deferred notice point after startup;
     * never render a modal dialog from pre-readiness filesystem recovery. */
    FN(int32_t (*)(void *,uint32_t),0x116fe000u)(0,4);
#endif
    void *menu=pnret_original_settings();
    if(!menu) return menu;
    void *item=FN(void *(*)(const uint16_t *,uint32_t,void *,uint32_t),0x1025ead8)
        (chinese()?label_zh:label_en,PNRET_COMMAND,(void *)pnret_cm24_activate,0);
    if(item) {
        FN(void (*)(void *,uint32_t),0x1025ea14)(item,1);
        FN(void (*)(void *,void *),0x1025eabc)(menu,item);
        ++pnret_cm24_menu_builds;
    }
    return menu;
}

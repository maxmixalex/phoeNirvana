/* SPDX-License-Identifier: MIT
 * Host control-flow fixture. The included definitions are copied verbatim
 * from the product source by test_nest.py. No native address is executed and
 * the transfer boundary does not model files, NAND or durable recovery. */
#include "pn_guest_ui64.h"
#include "pn_nest_native_cm24.h"
#include "pn_guest_64.h"
#include "pn_nest_cm24.h"
#include "../../src/lifecycle/cm24_log_pause.h"
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

struct pnnest_native_report pnnest_native_cm24;
static struct pnns_cm24_lease *active_lease;
static uint8_t status_visible,legacy_completed;
static uint32_t recovery_request;
static int native_entry(void *,uint32_t);
static void (*native_callback(uint32_t address))(void);
#define FN(type,address) ((type)native_callback(address))
#define NATIVE_ARM

struct response { int result; uint32_t pending,admission; };
static struct response replies[2];
static unsigned runs,resume_dialogs,return_dialogs,notices,setup_calls;
static unsigned current_checks,document_at,reenter_settings,cases;
static int resume_choice,return_choice,logger_paused,lease_held,fatal_code;
static char events[128];
static unsigned event_count;
static jmp_buf terminal_stop;
static void event(char code) {
    assert(event_count+1<sizeof(events));
    events[event_count++]=code;events[event_count]=0;
}
static void released(void) {
    assert(!logger_paused&&!lease_held&&!active_lease&&!pnnest_native_cm24.active);
}
int32_t pnlog_cm24_pause(struct pnlog_cm24_receipt *receipt) {
    assert(!logger_paused&&!lease_held&&!receipt->state);
    event('p');logger_paused=1;receipt->state=1;return 0;
}
int32_t pnns_cm24_acquire(struct pnns_cm24_lease *lease) {
    assert(logger_paused&&!lease_held&&!lease->active);
    event('a');lease_held=1;lease->active=1;return 0;
}
int32_t pnns_cm24_release(struct pnns_cm24_lease *lease) {
    assert(logger_paused&&lease_held&&lease->active&&!active_lease);
    event('u');lease_held=0;lease->active=0;return 0;
}
int32_t pnlog_cm24_resume(struct pnlog_cm24_receipt *receipt) {
    assert(logger_paused&&!lease_held&&receipt->state==1);
    event('l');logger_paused=0;receipt->state=2;return 0;
}
static int run(struct pnns_cm24_lease *lease,uint32_t direction) {
    assert(logger_paused&&lease_held&&lease->active&&runs<2);
    assert(direction==PNNEST_OUTBOUND);
    assert(recovery_request==(runs?PNNEST_OUTBOUND:0));
    event(runs?'r':'d');
    struct response response=replies[runs++];
    /* Boundary responses describe discovery/retry outcomes; the real callers
     * must decide whether to ask, retry, cancel or permit the return. */
    pnnest_native_cm24.direction=direction;
    pnnest_native_cm24.result=response.result;
    pnnest_native_cm24.pending=pnnest_native_cm24.recovery_pending=response.pending;
    pnnest_native_cm24.admission_refused=response.admission;
    pnnest_native_cm24.notice_pending=response.pending||response.result!=0;
    return response.result;
}
__attribute__((noreturn)) static void storage_stop(int rc) {
    fatal_code=rc;event('!');longjmp(terminal_stop,1);
}
static void retry_queue_setup(void) { released();++setup_calls; }
int pnnest_cm24_after_mount(struct pnns_cm24_lease *lease) {
    (void)lease;assert(0);return PNNEST_INVALID;
}
int pnnest_cm24_before_return(struct pnns_cm24_lease *lease) {
    (void)lease;assert(0);return PNNEST_INVALID;
}
static uint32_t current_document(void) {
    ++current_checks;return document_at&&current_checks>=document_at;
}
static const char *language(void) { return "en"; }
static int32_t dialog(void *parent,const uint16_t *title,const uint16_t *body,
                      const uint32_t *config) {
    (void)title;(void)body;(void)config;released();
    assert(!pnnest_native_cm24.return_ready);
    if(status_visible) {
        event('c');++resume_dialogs;
        if(reenter_settings) {
            reenter_settings=0;
            assert(!native_entry(parent,4));
            assert(resume_dialogs==1&&!notices);
        }
        return resume_choice;
    }
    event('f');++return_dialogs;return return_choice;
}
static void notice(void *parent,const uint16_t *title,const uint16_t *body,
                   const uint32_t *config) {
    (void)parent;(void)title;(void)body;(void)config;released();
    assert(status_visible);event('n');++notices;
}
static void (*native_callback(uint32_t address))(void) {
    switch(address) {
    case PNGUI_CURRENT_DOCUMENT:return (void (*)(void))current_document;
    case PNGUI_LANGUAGE:return (void (*)(void))language;
    case PNGUI_CONFIRM:return (void (*)(void))dialog;
    case PNG_SHOW_DIALOG_BOX2:return (void (*)(void))notice;
    default:assert(0);return 0;
    }
}

#include "nest_return_flow_under_test.inc"

static void reset(void) {
    memset(&pnnest_native_cm24,0,sizeof(pnnest_native_cm24));
    pnnest_native_cm24.return_ready=99; /* Every Return attempt must revoke it. */
    replies[0]=(struct response){PNNEST_PENDING_DURABILITY,2,0};
    replies[1]=(struct response){0,0,0};
    runs=resume_dialogs=return_dialogs=notices=setup_calls=0;
    current_checks=document_at=reenter_settings=0;
    resume_choice=return_choice=0x13ef;
    logger_paused=lease_held=fatal_code=0;active_lease=0;
    status_visible=legacy_completed=0;recovery_request=0;
    event_count=0;events[0]=0;
}
static void finish(int rc,unsigned ready,unsigned transfers,unsigned prompts,
                   unsigned returns,unsigned status,unsigned pending) {
    assert(native_entry(0,3)==rc);released();
    assert(pnnest_native_cm24.return_ready==ready&&runs==transfers);
    assert(resume_dialogs==prompts&&return_dialogs==returns&&notices==status);
    assert(pnnest_native_cm24.pending==pending&&pnnest_native_cm24.recovery_pending==pending);
    assert(!recovery_request&&!fatal_code);++cases;
}
static void cancellation_and_busy(void) {
    const int cancels[]={0,0x13f0,-1};
    for(unsigned i=0;i<sizeof(cancels)/sizeof(cancels[0]);i++) {
        reset();resume_choice=cancels[i];
        finish(PNNEST_CANCELLED,0,1,1,0,0,2);
        assert(pnnest_native_cm24.notice_pending&&!strcmp(events,"padulc"));
    }
    reset();status_visible=1;
    finish(PNNEST_BUSY,0,1,0,0,0,2);
    assert(pnnest_native_cm24.notice_pending&&!strcmp(events,"padul"));
    reset();document_at=2; /* Document appears between discovery and review. */
    finish(PNNEST_BUSY,0,1,0,0,0,2);
    reset();document_at=1;
    finish(PNNEST_BUSY,0,0,0,0,0,0);
    reset();reenter_settings=1;resume_choice=0x13f0;
    finish(PNNEST_CANCELLED,0,1,1,0,0,2);
    assert(setup_calls==1&&pnnest_native_cm24.notice_pending);
}
static void resumed_outcome(void) {
    reset();finish(0,1,2,1,0,0,0);
    assert(!strcmp(events,"padulcparul"));
    reset();replies[0]=(struct response){0,0,0};
    finish(0,1,1,0,0,0,0);assert(!strcmp(events,"padul"));
    reset();document_at=3; /* Recheck after successful retry still blocks exit. */
    finish(PNNEST_CANCELLED,0,2,1,0,0,0);
    reset();replies[1]=(struct response){PNNEST_PENDING_DURABILITY,1,0};
    finish(0,1,2,1,0,1,1); /* Existing policy, not recovery qualification. */
}
static void resource_outcomes(void) {
    const int resources[]={PNNEST_LOW_BATTERY,PNNEST_NO_SPACE,PNNEST_NO_MEMORY};
    for(unsigned retry=0;retry<2;retry++)for(unsigned i=0;i<3;i++)for(unsigned accept=0;accept<2;accept++) {
        reset();replies[retry]=(struct response){resources[i],2,1};
        return_choice=accept?0x13ef:0x13f0;
        finish(accept?0:PNNEST_CANCELLED,accept,1+retry,retry,1,0,2);
        assert(pnnest_native_cm24.return_choice==return_choice);
        assert(!pnnest_native_cm24.notice_pending);
    }
}
static void terminal_errors(void) {
    const int errors[]={PNNEST_IO,PNNEST_NO_SPACE};
    for(unsigned i=0;i<2;i++) {
        reset();replies[1]=(struct response){errors[i],2,0};
        if(!setjmp(terminal_stop)) { (void)native_entry(0,3);assert(0); }
        assert(fatal_code==errors[i]&&!pnnest_native_cm24.return_ready);
        assert(runs==2&&resume_dialogs==1&&!return_dialogs&&!notices);
        assert(logger_paused&&lease_held&&!strcmp(events,"padulcpar!"));
        ++cases;
    }
}
static void settings_keeps_historical_notice(void) {
    reset();pnnest_native_cm24.return_ready=0;
    pnnest_native_cm24.direction=PNNEST_OUTBOUND;
    pnnest_native_cm24.pending=pnnest_native_cm24.recovery_pending=2;
    pnnest_native_cm24.result=PNNEST_PENDING_DURABILITY;
    pnnest_native_cm24.notice_pending=1;resume_choice=0x13f0;
    assert(!native_entry(0,4));released();
    assert(!pnnest_native_cm24.return_ready&&!runs&&setup_calls==1);
    assert(resume_dialogs==1&&notices==1&&!return_dialogs);
    assert(pnnest_native_cm24.pending==2&&pnnest_native_cm24.recovery_pending==2);
    assert(!recovery_request&&!strcmp(events,"cn"));++cases;
}
int main(void) {
    cancellation_and_busy();resumed_outcome();resource_outcomes();terminal_errors();
    settings_keeps_historical_notice();
    printf("{\"status\":\"PASS\",\"cases\":%u,\"cancel_keeps_pending\":true,"
           "\"retry_result_propagated\":true,\"dialogs_after_storage_release\":true,"
           "\"native_OS_executed\":false,\"durable_recovery_qualified\":false}\n",cases);
    return 0;
}

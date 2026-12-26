/* SPDX-License-Identifier: MIT
 * Experimental CM24 startup recovery before the original FS-ready publish.
 * Failure deliberately stops before ordinary file users. Native error UI and
 * full crash/foreign-client qualification remain separate integration gates.
 */
#include "pn_guest_64.h"
#include "cm24_boot_recover.h"
#ifdef PN_BROWSER_RUNTIME
extern void pnbc_cm24_directory_event(uint32_t,int32_t);
#endif
#ifdef PN_NEST_RUNTIME
#include "pn_nest_native_cm24.h"
#include "pn_nest.h"
#include "pn_nest_retained.h"
extern int pnnest_cm24_startup_transfer(void);
struct pnnest_retained pnbr_nest_handoff __attribute__((section(".pnnest_handoff"),used));
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
#define CURRENT 0x1149a060u
#define EXECUTE 0x1149a068u
#define MAGIC 0x52424e50u
#define NU_END (-3024)
#define REL_END 18
#define NATIVE_ARM __attribute__((target("arm")))
struct pnbr_cm24_receipt pnbr_cm24;
const uint32_t pnbr_pending_save_mode=1;
static void zero(void *v,uint32_t n){uint8_t *p=v;while(n--)*p++=0;}
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static uint32_t task(void){return FN(uint32_t (*)(void),PNG_CURRENT_TASK)();}
/* Read the native ARM service context, independently of the portable helper's
 * Thumb execution bit. The mode and interrupt masks remain unmodified. */
NATIVE_ARM __attribute__((noinline)) static uint32_t native_status(void){
    uint32_t status;__asm__ volatile("mrs %0,cpsr":"=r"(status));return status;
}
static uint32_t length(const char *s){for(uint32_t n=0;n<256;n++)if(!s[n])return n;return 256;}
static void copy(char *d,const char *s,uint32_t n){while(n--)*d++=*s++;}

/* The normal watchdog TASK cannot run while this namespace lease disables
 * preemption. Reuse its original nonblocking feed, including the original
 * clock query. Do not alter CONTROL/RESETEN, scheduler or filesystem readiness. */
static void feed_watchdog(void){
    FN(void (*)(void),0x10338ee4u)();pnbr_cm24.watchdog_feed_calls++;
}
/* The original POSIX /dev/ prefix selects virtual devices, even when physical
 * A:\dev exists. All startup file operations address the leased A namespace
 * explicitly; the original converter accepts A:/ and converts its slashes.
 * The native 256-byte path envelope includes the two-byte drive prefix and
 * NUL. Long paths are reported, never truncated or treated as absent. */
static int native_path(const char *from,char *to){
    uint32_t n=length(from);
    if(!n||n>CM24_CANONICAL_PATH_MAX_BYTES||from[0]!='/'){
        pnbr_cm24.native_path_rejections++;
        int32_t *error=cm24_native_file_api.errno_addr();if(error)*error=0x26;
        return -1;
    }
    to[0]='A';to[1]=':';copy(to+2,from,n+1);return 0;
}
static int32_t boot_stat(const char *name,struct cm24_nuc_stat *stat){
    char p[256];feed_watchdog();return native_path(name,p)?-1:cm24_native_file_api.stat(p,stat);
}
static int32_t boot_open(const char *name,uint32_t flags,uint32_t mode){
    char p[256];feed_watchdog();return native_path(name,p)?-1:cm24_native_file_api.open(p,flags,mode);
}
static int32_t boot_read(int32_t fd,void *data,uint32_t bytes){
    feed_watchdog();return cm24_native_file_api.read(fd,data,bytes);
}
static int32_t boot_rename(const char *old_name,const char *new_name){
    char a[256],b[256];feed_watchdog();
    return native_path(old_name,a)||native_path(new_name,b)?-1:cm24_native_file_api.rename(a,b);
}
static int32_t boot_unlink(const char *name){
    char p[256];feed_watchdog();return native_path(name,p)?-1:cm24_native_file_api.unlink(p);
}
static const struct cm24_file_api boot_file_api={
    boot_stat,boot_open,boot_read,
    (int32_t (*)(int32_t,const void *,uint32_t))PNG_WRITE,
    (int32_t (*)(int32_t))PNG_CLOSE,
    boot_rename,boot_unlink,(int32_t *(*)(void))PNG_ERRNO_ADDR
};

static void lower_result(uint32_t kind,int32_t status){
    if(!pnbr_cm24.active)return;
    if(task()!=pnbr_cm24.task){pnbr_cm24.foreign_lower_calls++;return;}
    pnbr_cm24.lower_calls++;
    pnbr_cm24.lower_status=pnbr_cm24.expected_lower==kind?status:PNBR_CONTEXT;
}
NATIVE_ARM int32_t pnbr_cm24_find_first_lower(uint32_t volume,const char *pattern,uint32_t required,uint32_t allowed,void *info){
    int32_t rc=FN(int32_t (*)(uint32_t,const char *,uint32_t,uint32_t,void *),0x104d3110u)
        (volume,pattern,required,allowed,info);
#ifdef PN_NEST_RUNTIME
    pnnest_cm24_directory_event(1,rc);
#endif
#ifdef PN_BROWSER_RUNTIME
    pnbc_cm24_directory_event(1,rc);
#endif
    lower_result(1,rc);return rc;
}
NATIVE_ARM int32_t pnbr_cm24_find_next_lower(void *info){
    int32_t rc=FN(int32_t (*)(void *),0x104d325cu)(info);
#ifdef PN_NEST_RUNTIME
    pnnest_cm24_directory_event(2,rc);
#endif
#ifdef PN_BROWSER_RUNTIME
    pnbc_cm24_directory_event(2,rc);
#endif
    lower_result(2,rc);return rc;
}
static int cursor_identity(void){
    uint32_t *s=pnbr_cm24.dstat;
    return s[0x124/4]==pnbr_cm24.lease.mount&&s[0x12c/4]==word(pnbr_cm24.lease.mount+0x1c)&&
        s[0x128/4]>=0x10000000u&&s[0x128/4]<=0x11fffc98u&&!(s[0x128/4]&3u);
}
static int decoded(struct pnbr_entry *e){
    const uint8_t *s=(const uint8_t *)pnbr_cm24.dstat;
    if(!cursor_identity())return PNBR_CONTEXT;
    uint32_t n=length((const char *)s+0xd);if(!n||n>=256)return PNBR_NAME;
    copy(e->name,(const char *)s+0xd,n+1);e->attributes=s[0x10d];return PNBR_ENTRY;
}
static int checked_status(int32_t rc,uint32_t first,struct pnbr_entry *e){
    pnbr_cm24.last_nu_status=rc;pnbr_cm24.expected_lower=0;
    if(pnbr_cm24.lower_calls!=pnbr_cm24.lower_expected_sequence+1)return PNBR_DIRECTORY;
    if(!rc){
        if(pnbr_cm24.lower_status)return PNBR_DIRECTORY;
        if(first)pnbr_cm24.native_cursor_active=1;
        return decoded(e);
    }
    /* Both original REL wrappers collapse every lower failure to NU_END.
     * Only the exact original lower end status qualifies as clean EOF. */
    if(rc!=NU_END||pnbr_cm24.lower_status!=REL_END)return PNBR_DIRECTORY;
    if(first){
        if(pnbr_cm24.dstat[0x128/4]||pnbr_cm24.dstat[0x12c/4])return PNBR_CONTEXT;
    }else if(!cursor_identity())return PNBR_CONTEXT;
    return PNBR_END;
}
static int first(void *unused,const char *path,struct pnbr_entry *e){
    (void)unused;if(pnbr_cm24.native_cursor_active)return PNBR_CONTEXT;
    feed_watchdog();
    uint32_t n=length(path);if(!n||n>=256||path[0]!='/')return PNBR_NAME;
    uint32_t need=2+n+(n!=1)+4;if(need>sizeof(pnbr_cm24.pattern))return PNBR_LIMIT;
    char *p=pnbr_cm24.pattern;p[0]='A';p[1]=':';
    for(uint32_t i=0;i<n;i++)p[2+i]=path[i]=='/'?'\\':path[i];
    uint32_t at=2+n;if(n!=1)p[at++]='\\';
    /* The exact wildcard used by native POSIX opendir, including extensionless
     * directories under this REL implementation. */
    p[at++]='*';p[at++]='.';p[at++]='*';p[at]=0;
    zero(pnbr_cm24.dstat,sizeof(pnbr_cm24.dstat));
    pnbr_cm24.expected_lower=1;pnbr_cm24.lower_expected_sequence=pnbr_cm24.lower_calls;
    pnbr_cm24.cursor_first_calls++;
    int32_t rc=FN(int32_t (*)(void *,const char *),PNG_NU_GET_FIRST)(pnbr_cm24.dstat,p);
    return checked_status(rc,1,e);
}
static int next(void *unused,struct pnbr_entry *e){
    (void)unused;if(!pnbr_cm24.native_cursor_active||!cursor_identity())return PNBR_CONTEXT;
    feed_watchdog();
    pnbr_cm24.expected_lower=2;pnbr_cm24.lower_expected_sequence=pnbr_cm24.lower_calls;
    pnbr_cm24.cursor_next_calls++;
    int32_t rc=FN(int32_t (*)(void *),PNG_NU_GET_NEXT)(pnbr_cm24.dstat);
    return checked_status(rc,0,e);
}
static int close_cursor(void *unused){
    (void)unused;if(!pnbr_cm24.native_cursor_active||!cursor_identity())return PNBR_CONTEXT;
    pnbr_cm24.cursor_close_calls++;
    int32_t rc=FN(int32_t (*)(void *),PNG_NU_DONE)(pnbr_cm24.dstat);pnbr_cm24.last_nu_status=rc;
    if(rc||pnbr_cm24.dstat[0x124/4]||pnbr_cm24.dstat[0x128/4])return PNBR_DIRECTORY;
    pnbr_cm24.native_cursor_active=0;return PNBR_OK;
}
static int sync_owner(void *unused){(void)unused;feed_watchdog();return pnfs_cm24_sync(&pnbr_cm24.sync);}
static int recover(void *unused,const char *path){
    (void)unused;
    static const char name[]=PNSV_INTENT_NAME;
    uint32_t n=length(path),prefix=n+(n!=1);
    if(!n||n>=256)return PNSV_INVALID;
    /* The original publisher also rejects a journal whose absolute path
     * cannot fit. Such a directory cannot contain a publisher-created intent. */
    if(prefix+sizeof(name)>256)return PNSV_ABSENT;
    copy(pnbr_cm24.journal,path,n);if(n!=1)pnbr_cm24.journal[n]='/';
    copy(pnbr_cm24.journal+prefix,name,sizeof(name));
    if(cm24_file_owner_init(&pnbr_cm24.files,&boot_file_api,path,sync_owner,0))return PNSV_INVALID;
    int rc=pnsv_recover(&cm24_file_io,&pnbr_cm24.files,pnbr_cm24.journal);
    pnbr_cm24.last_recovery_status=rc;
    if(pnbr_cm24.files.faulted||pnbr_cm24.files.open_descriptors)return PNSV_IO;
    return rc;
}
static const struct pnbr_api api={recover,first,next,close_cursor};
NATIVE_ARM __attribute__((noinline,noreturn)) void pnbr_cm24_terminal(void){
    pnbr_cm24.stage=0xffu;uint32_t status;__asm__ volatile("mrs %0,cpsr":"=r"(status));
    pnbr_cm24.terminal_irq_masks=status&0xc0u;
    pnbr_cm24.terminal_preemption_before=FN(int32_t (*)(uint32_t),0x103a84a0u)(8);
#ifdef PN_BOOT_ERROR_DISPLAY
    extern int pnna_error(uint32_t);
    (void)pnna_error((uint32_t)pnbr_cm24.result);
#endif
    for(;;){
        feed_watchdog();
        for(volatile uint32_t i=0;i<65536u;i++)__asm__ volatile("nop");
    }
}
static void release_lease(void){
    pnbr_cm24.active=0;
    pnbr_cm24.release_status=pnns_cm24_release(&pnbr_cm24.lease);
    if(pnbr_cm24.release_status){pnbr_cm24.result=PNBR_RELEASE;pnbr_cm24_terminal();}
}
static void acquire_lease(void){
    pnbr_cm24.lease_status=pnns_cm24_acquire(&pnbr_cm24.lease);
    if(pnbr_cm24.lease_status){pnbr_cm24.result=PNBR_LEASE;pnbr_cm24_terminal();}
}
__attribute__((noinline)) static int32_t startup(uint32_t argument){
    if(pnbr_cm24.magic){pnbr_cm24.result=PNBR_CONTEXT;pnbr_cm24_terminal();}
    zero(&pnbr_cm24,sizeof(pnbr_cm24));pnbr_cm24.magic=MAGIC;pnbr_cm24.stage=1;
    pnbr_cm24.original_init_calls=1;
    int32_t rc=FN(int32_t (*)(uint32_t),0x10493b54u)(argument);
    pnbr_cm24.original_init_status=rc;
    if(rc){pnbr_cm24.result=PNBR_CONTEXT;pnbr_cm24_terminal();}
    pnbr_cm24.task=task();uint32_t status=native_status();
    pnbr_cm24.ready_bits_before=word(0x11458c18u);
    pnbr_cm24.documents_initialized=*(volatile uint8_t *)(uintptr_t)0x113cf3b4u!=0;
    pnbr_cm24.logger_backing_before=word(0x114fb63cu);
    if((status&0xffu)!=0x13u||!pnbr_cm24.task||pnbr_cm24.task!=word(CURRENT)||pnbr_cm24.task!=word(EXECUTE)||
       word(pnbr_cm24.task+12)!=0x5441534bu||word(pnbr_cm24.task+0x5c)!=0x1002f474u||
       (pnbr_cm24.ready_bits_before&2u)||pnbr_cm24.documents_initialized||pnbr_cm24.logger_backing_before||word(0x114fb640u)){
        pnbr_cm24.result=PNBR_CONTEXT;pnbr_cm24_terminal();
    }
    pnbr_cm24.stage=2;acquire_lease();
    if(pnbr_cm24.lease.open_files){pnbr_cm24.result=PNBR_LEASE;pnbr_cm24_terminal();}
    pnbr_cm24.stage=3;pnbr_cm24.active=1;
#ifdef PN_NEST_RUNTIME
    pnbr_cm24.result=pnbr_walk_root_pending(&api,0,&pnbr_cm24.walk,&pnbr_cm24.pending);
    if((pnbr_cm24.result!=PNBR_OK&&pnbr_cm24.result!=PNBR_PENDING_SAVE)||
       !pnbr_cm24.walk.finished||pnbr_cm24.walk.iterator_open||
       pnbr_cm24.native_cursor_active||pnbr_cm24.files.open_descriptors||pnbr_cm24.files.faulted)
        pnbr_cm24_terminal();
#else
    pnbr_cm24.result=pnbr_walk_root(&api,0,&pnbr_cm24.walk);
    if(pnbr_cm24.result||pnbr_cm24.native_cursor_active||pnbr_cm24.files.open_descriptors)pnbr_cm24_terminal();
#endif
    pnbr_cm24.stage=4;release_lease();
    pnbr_cm24.stage=5;pnbr_cm24.completed=1;return 0;
}
NATIVE_ARM int32_t pnbr_cm24_startup(uint32_t argument){return startup(argument);}
#ifdef PN_NEST_RUNTIME
/* The UI callback owns no storage resource and performs no file operation.
 * The modal is only an explicit pending-save notice, never a claim that an
 * uncommitted temporary is complete, valid, or safe to replace its target. */
__attribute__((noinline)) static void pending_notice(void){
    if(pnbr_cm24.magic!=MAGIC||pnbr_cm24.stage!=8||!pnbr_cm24.completed||
       pnbr_cm24.result!=PNBR_PENDING_SAVE||!pnbr_cm24.pending.files||
       !pnbr_cm24.pending_notice_armed||pnbr_cm24.pending_notice_shown||
       pnbr_cm24.active||pnbr_cm24.lease.active||pnbr_cm24.native_cursor_active||
       pnbr_cm24.files.open_descriptors)return;
    pnbr_cm24.pending_notice_armed=0;pnbr_cm24.pending_notice_shown=1;
    const char *language=FN(const char *(*)(void),0x10061c3cu)();
    int zh=language&&language[0]=='z'&&language[1]=='h';
    static const char id[]="DLG PHOE - Save";
    const uint32_t config[2]={(uint32_t)(uintptr_t)id,0};
    FN(void (*)(void *,const uint16_t *,const uint16_t *,const uint32_t *),PNG_SHOW_DIALOG_BOX2)
        (0,zh?u"保存尚未完成":u"Unfinished save",
         zh?u"未完成的 .pn34tmp.tns 已保留。请打开并用新名称另存为；无法打开时保留副本。":
            u"Unfinished .pn34tmp.tns kept. Open and Save As a new name. Keep unreadable copies.",config);
}
NATIVE_ARM void pnbr_cm24_pending_notice(void){pending_notice();}
/* The original startup has initialized Documents and enabled the logger.
 * Before its final file/UI control call, use the same acknowledged logger
 * pause and namespace lease as normal Return. Do not admit an unpaused log
 * backing handle or reorder any original initialization call. */
NATIVE_ARM uint32_t pnbr_cm24_nest_before_ui(uint32_t mode,uint32_t context){
    uint32_t status;__asm__ volatile("mrs %0,cpsr":"=r"(status));
    if(pnbr_cm24.magic!=MAGIC||pnbr_cm24.stage!=5||pnbr_cm24.completed!=1||
       pnbr_cm24.active||pnbr_cm24.lease.active||task()!=pnbr_cm24.task||
       mode||(status&0xffu)!=0x13u||pnbr_cm24.task!=word(CURRENT)||pnbr_cm24.task!=word(EXECUTE)||
       (word(0x11458c18u)&18u)!=18u||!word(0x114fb63cu)||word(0x114fb640u)!=1u){
        pnbr_cm24.result=PNBR_CONTEXT;pnbr_cm24_terminal();
    }
    pnbr_cm24.stage=6;
    int nest_result=pnnest_cm24_startup_transfer();
#ifdef PN_NEST_CAPACITY
    if(!pnnest_cm24_startup_result(nest_result)) {
#else
    if(nest_result!=PNNEST_OK&&nest_result!=PNNEST_ABSENT&&
       nest_result!=PNNEST_PENDING_DURABILITY&&nest_result!=PNNEST_CONFLICT&&
       nest_result!=PNNEST_LIMIT&&nest_result!=PNNEST_LOW_BATTERY&&nest_result!=PNNEST_CANCELLED) {
#endif
        pnbr_cm24.result=nest_result;pnbr_cm24_terminal();
    }
    if(pnbr_cm24.result==PNBR_PENDING_SAVE){
        if(pnnest_cm24_set_home_notice(pnbr_cm24_pending_notice)){
            pnbr_cm24.result=PNBR_CONTEXT;pnbr_cm24_terminal();
        }
        pnbr_cm24.pending_notice_armed=1;
    }
    pnbr_cm24.stage=8;
    return FN(uint32_t (*)(uint32_t,uint32_t),0x1002e1bcu)(mode,context);
}
#endif

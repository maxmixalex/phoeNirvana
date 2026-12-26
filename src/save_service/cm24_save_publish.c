/* SPDX-License-Identifier: MIT
 * Experimental ordinary-UI CM24 publication coordinator. The native lease
 * has concrete ownership but does not yet qualify every foreign FS client;
 * the bound module manifest must retain that limitation until gate closure.
 */
#include "pn_guest_64.h"
#include "cm24_save_publish.h"
#ifdef PNFT_TEMP_OWNER
#include "cm24_temp_owner.h"
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
#define MAGIC 0x34565350u
extern int pn34_original_save(void *,const char *);
const uint32_t pn34_save_guard_mode=3;
struct pnsp_cm24_receipt pnsp_cm24;
struct pnsp_serializer_receipt pnsp_serializer;
struct pnsp_staging_receipt pnsp_staging;

static void zero(void *v,uint32_t n){uint8_t *p=v;while(n--)*p++=0;}
static uint32_t len(const char *s){if(!s)return 256;for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static int equal(const char *a,const char *b,uint32_t n){while(n--)if(*a++!=*b++)return 0;return 1;}
static void copy(char *d,const char *s,uint32_t n){while(n--)*d++=*s++;}
static int canonical(const char *s,uint32_t n){
    if(!n||n>=256||s[0]!='/')return 0;
    if(n==1)return 1;
    uint32_t start=1;
    for(uint32_t i=1;i<=n;i++){
        if(i==n||s[i]=='/'){
            uint32_t part=i-start;
            if(!part||(part==1&&s[start]=='.')||(part==2&&s[start]=='.'&&s[start+1]=='.'))return 0;
            start=i+1;
        }else if((uint8_t)s[i]<32||s[i]==127||s[i]=='\\'||s[i]==':')return 0;
    }
    return 1;
}
static int directory(char *d,const char *s){
    uint32_t n=len(s);if(!n||n>=256)return 0;
    while(n>1&&s[n-1]=='/')n--;
    if(!canonical(s,n))return 0;
    copy(d,s,n);d[n]=0;return 1;
}
int pnsp_resolve_paths(struct pnsp_paths *p,const char *docs,const char *cwd,const char *name){
    static const char journal[]=PNSV_INTENT_NAME;
    if(!p)return PNSP_PATH;
    zero(p,sizeof(*p));
    if(!directory(p->documents,docs)||!directory(p->cwd,cwd))return PNSP_PATH;
    uint32_t n=len(name),c=len(p->cwd),d=len(p->documents),total=n;
    if(!n||n>=256)return PNSP_PATH;
    if(name[0]!='/'){
        uint32_t prefix=c+(c!=1);
        if(prefix+n>=256)return PNSP_PATH;
        copy(p->target,p->cwd,c);if(c!=1)p->target[c]='/';
        copy(p->target+prefix,name,n+1);total=prefix+n;
    }else copy(p->target,name,n+1);
    if(!canonical(p->target,total)||total<=d+1||!equal(p->target,p->documents,d)||
       p->target[d]!='/'||total+sizeof(PNSV_TEMP_SUFFIX)>CM24_CANONICAL_PATH_MAX_BYTES+1u||
       pnsv_reserved_name(p->target,total))return PNSP_PATH;
    uint32_t slash=total;
    while(slash&&p->target[slash-1]!='/')slash--;
    if(slash<=d||slash+sizeof(journal)>CM24_CANONICAL_PATH_MAX_BYTES+1u)return PNSP_PATH;
    copy(p->directory,p->target,slash-1);p->directory[slash-1]=0;
    copy(p->temporary,p->target,total);copy(p->temporary+total,PNSV_TEMP_SUFFIX,sizeof(PNSV_TEMP_SUFFIX));
    copy(p->journal,p->target,slash);copy(p->journal+slash,journal,sizeof(journal));
    if(equal(p->target,p->journal,total+1))return PNSP_PATH;
    return PNSP_OK;
}
static int32_t current_drive(void){return FN(int32_t (*)(void),0x104952e4u)();}
static int cwd_stable(void){
    char cwd[256];char normalized[256];
    if(current_drive()!=0||FN(char *(*)(char *,uint32_t),PNG_GETCWD)(cwd,sizeof(cwd))!=cwd||
       !directory(normalized,cwd))return 0;
    uint32_t n=len(normalized);return n==len(pnsp_cm24.paths.cwd)&&equal(normalized,pnsp_cm24.paths.cwd,n);
}
static int sync_owner(void *unused){(void)unused;return pnfs_cm24_sync(&pnsp_cm24.sync);}
void pn34_save_note_error(uint32_t reason,int32_t status){
    if(pnsp_cm24.busy&&pnsp_cm24.stage==4&&pnsp_cm24.serialization_called&&
       FN(uint32_t (*)(void),PNG_CURRENT_TASK)()==pnsp_cm24.task){
        pnsp_cm24.native_error_bits|=reason;pnsp_cm24.native_last_status=status;
    }
}
void pn34_save_note_source(uint32_t source){
    if(pnsp_cm24.busy&&pnsp_cm24.stage==4&&pnsp_cm24.serialization_called&&
       FN(uint32_t (*)(void),PNG_CURRENT_TASK)()==pnsp_cm24.task)
        pnsp_serializer.failure_sources|=source;
}
__attribute__((noinline,noreturn)) void pnsp_cm24_terminal(void){
    pnsp_cm24.faulted=1;pnsp_cm24.stage=0xffu;
    uint32_t status;__asm__ volatile("mrs %0,cpsr":"=r"(status));
    pnsp_cm24.terminal_irq_masks=status&0xc0u;
    pnsp_cm24.terminal_preemption_before=FN(int32_t (*)(uint32_t),0x103a84a0u)(8);
    /* Do not claim cleanup, resume the logger, retry I/O, or restart. IRQs
     * retain their native state; the offline model observes this stop point. */
    for(;;)__asm__ volatile("nop");
}
static int failed(int result,uint32_t sticky){
    pnsp_cm24.result=result;if(sticky)pnsp_cm24.faulted=1;
    if(pnsp_cm24.document)
        ((volatile uint32_t *)(uintptr_t)pnsp_cm24.document)[4]=pnsp_cm24.previous_modified;
#ifdef PNFT_TEMP_OWNER
    /* A failed post-reservation attempt cannot silently forget a live fd.
     * Until bounded OOM cleanup is separately proven, retain its exact state. */
    if(pnft_cm24.active)pnsp_cm24_terminal();
#endif
    pnsp_cm24.busy=0;return 0;
}
static int release_and_resume(void){
    if(pnsp_cm24.lease.active){
        pnsp_cm24.release_status=pnns_cm24_release(&pnsp_cm24.lease);
        if(pnsp_cm24.release_status){pnsp_cm24.result=PNSP_RELEASE;pnsp_cm24_terminal();}
    }
    pnsp_cm24.resume_status=pnlog_cm24_resume(&pnsp_cm24.logger);
    if(pnsp_cm24.resume_status){pnsp_cm24.result=PNSP_RESUME;pnsp_cm24_terminal();}
    return 0;
}
#ifdef PNSP_RETRY_CLEANUP
#ifndef PNFT_TEMP_OWNER
#error "Checked retry cleanup requires the retained native temporary descriptor"
#endif
/* These four source bits come from exact NULL checks. The XML constructor
 * frees its partial allocations; the flatten-result check follows the XML
 * destructor; a failed page constructor precedes its context initializers.
 * General serializer/init failures and every I/O error remain excluded. */
int pnsp_cm24_retryable_serializer(void){
    const struct pnsp_serializer_receipt *t=&pnsp_serializer;
    if(pnsp_cm24.stage!=4||!pnsp_cm24.busy||pnsp_cm24.faulted||
       pnsp_cm24.serializer_status!=0||pnsp_cm24.native_error_bits||
       !pnsp_cm24.serialization_called||!pnsp_cm24.temp_reserved||pnsp_cm24.publication_complete||
       t->attempt!=pnsp_cm24.attempt||t->archive_open_calls!=1||!t->path_matches_reserved||
       t->dirty_after_restore!=pnsp_cm24.previous_modified||t->temporary_removed||t->retry_eligible||
       t->cleanup_status||t->ferror_before||t->flush_status||t->ferror_after||t->close_status||
       pnsp_cm24.files.faulted||pnsp_cm24.files.open_descriptors||
       pnsp_cm24.files.opened!=pnsp_cm24.files.closed||
       !pnft_cm24.active||pnft_cm24.phase!=PNFT_HELD||pnft_cm24.result||
       pnft_cm24.owner!=pnsp_cm24.task||pnft_cm24.descriptor<0)return 0;
    if(t->failure_sources==PNSP_ARCHIVE_OOM)
        return !t->archive_opened&&!t->archive&&!t->file&&!t->archive_close_calls&&
            !t->fflush_calls&&!t->fclose_calls&&!t->archive_freed&&!t->close_complete;
    if(t->failure_sources!=PNSP_XML_OBJECT_OOM&&t->failure_sources!=PNSP_XML_BUFFER_OOM&&
       t->failure_sources!=PNSP_PAGE_OBJECT_OOM)return 0;
    return t->archive_opened==1&&t->archive&&t->file&&t->archive_close_calls==1&&
        t->fflush_calls==1&&t->fclose_calls==1&&t->archive_freed==1&&t->close_complete==1;
}
static int cleanup_serializer_oom(void){
    struct pnsv_fingerprint original;
    pnsp_cm24.stage=8;pnsp_serializer.cleanup_status=PNSP_SERIALIZE;
    zero(&pnsp_cm24.logger,sizeof(pnsp_cm24.logger));
    zero(&pnsp_cm24.lease,sizeof(pnsp_cm24.lease));
    pnsp_cm24.pause_status=pnlog_cm24_pause(&pnsp_cm24.logger);
    if(pnsp_cm24.pause_status)goto uncertain;
    pnsp_cm24.lease_status=pnns_cm24_acquire(&pnsp_cm24.lease);
    if(pnsp_cm24.lease_status||!cwd_stable())goto uncertain;
    /* drop_descriptor rechecks the retained POSIX -> VFS generation -> REL
     * ownership chain under this new lease before the only raw close. */
    if(pnft_cm24_drop_descriptor(&pnsp_cm24.lease))goto uncertain;
    pnsp_staging.reservation_released=1;
    if(cm24_file_io.remove(&pnsp_cm24.files,pnsp_cm24.paths.temporary))goto uncertain;
    pnsp_serializer.temporary_removed=1;
    if(cm24_file_io.sync(&pnsp_cm24.files))goto uncertain;
    if(cm24_file_io.fingerprint(&pnsp_cm24.files,pnsp_cm24.paths.temporary,&original)!=PNSV_ABSENT)
        goto uncertain;
    int rc=cm24_file_io.fingerprint(&pnsp_cm24.files,pnsp_cm24.paths.target,&original);
    if(rc!=pnsp_staging.original_status||
       (rc==PNSV_OK&&!equal((char *)&original,(char *)&pnsp_staging.original,sizeof(original)))||
       pnsp_cm24.files.faulted||pnsp_cm24.files.open_descriptors||
       pnsp_cm24.files.opened!=pnsp_cm24.files.closed)goto uncertain;
    if(pnft_cm24_disarm(&pnsp_cm24.lease))goto uncertain;
    release_and_resume();
    pnsp_serializer.cleanup_status=0;pnsp_serializer.retry_eligible=1;pnsp_cm24.stage=9;
    return failed(PNSP_SERIALIZE,0);
uncertain:
    /* No second attempt to close/unlink/sync after an unknown result. Keep
     * the original source, remaining fd identity and cleanup stage visible. */
    pnsp_cm24.result=PNSP_SERIALIZE;pnsp_cm24_terminal();
}
#endif
int pn34_save_guard(void *document,const char *filename){
    if(pnsp_cm24.busy||pnsp_cm24.faulted)return 0;
    uint32_t attempt=pnsp_cm24.attempt+1;
    zero(&pnsp_cm24,sizeof(pnsp_cm24));pnsp_cm24.magic=MAGIC;pnsp_cm24.attempt=attempt;
    zero(&pnsp_serializer,sizeof(pnsp_serializer));pnsp_serializer.attempt=attempt;
    zero(&pnsp_staging,sizeof(pnsp_staging));
    if(!document||!filename)return failed(PNSP_CONTEXT,0);
    pnsp_cm24.document=(uint32_t)(uintptr_t)document;
    pnsp_cm24.previous_modified=((volatile uint32_t *)document)[4];
    pnsp_cm24.task=FN(uint32_t (*)(void),PNG_CURRENT_TASK)();pnsp_cm24.busy=1;pnsp_cm24.stage=1;
    uint32_t status;__asm__ volatile("mrs %0,cpsr":"=r"(status));
    if(!pnsp_cm24.task||((status&31u)!=0x13u&&(status&31u)!=0x1fu)||(status&0xc0u))
        return failed(PNSP_CONTEXT,0);
    char cwd[256];const char *docs=FN(const char *(*)(void),PNG_GET_DOCUMENTS_DIR)();
    if(current_drive()!=0||FN(char *(*)(char *,uint32_t),PNG_GETCWD)(cwd,sizeof(cwd))!=cwd||
       pnsp_resolve_paths(&pnsp_cm24.paths,docs,cwd,filename))return failed(PNSP_PATH,0);
    uint32_t publication=0;
acquire:
    pnsp_cm24.pause_status=pnlog_cm24_pause(&pnsp_cm24.logger);
    if(pnsp_cm24.pause_status){
        pnsp_cm24.result=PNSP_PAUSE;
        if(pnsp_cm24.logger.state)pnsp_cm24_terminal();
        return failed(PNSP_PAUSE,publication);
    }
    pnsp_cm24.stage=2;pnsp_cm24.lease_status=pnns_cm24_acquire(&pnsp_cm24.lease);
    if(pnsp_cm24.lease_status){
        if(pnsp_cm24.lease.release_fault){pnsp_cm24.result=PNSP_LEASE;pnsp_cm24_terminal();}
        release_and_resume();return failed(PNSP_LEASE,publication);
    }
    if(!cwd_stable()){release_and_resume();return failed(PNSP_CWD_CHANGED,publication);}
    if(publication)goto publish;
    if(cm24_file_owner_init(&pnsp_cm24.files,&cm24_native_file_api,pnsp_cm24.paths.directory,sync_owner,0)){
        release_and_resume();return failed(PNSP_PATH,0);
    }
    pnsp_cm24.stage=3;
    pnsp_cm24.recovery_status=pnsv_recover(&cm24_file_io,&pnsp_cm24.files,pnsp_cm24.paths.journal);
    if(pnsp_cm24.recovery_status!=PNSV_OK&&pnsp_cm24.recovery_status!=PNSV_ABSENT){
        pnsp_cm24.result=PNSP_RECOVER;pnsp_cm24_terminal();
    }
    pnsp_staging.original_status=cm24_file_io.fingerprint(&pnsp_cm24.files,
        pnsp_cm24.paths.target,&pnsp_staging.original);
    if(pnsp_staging.original_status!=PNSV_OK&&pnsp_staging.original_status!=PNSV_ABSENT){
        pnsp_cm24.result=PNSP_RECOVER;pnsp_cm24_terminal();
    }
#ifdef PNFT_TEMP_OWNER
    if(pnft_cm24_arm(&pnsp_cm24.lease,pnsp_cm24.paths.temporary)){
        pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();
    }
#endif
    int32_t fd=cm24_native_file_api.open(pnsp_cm24.paths.temporary,0x32u,0600u);
    if(fd<0){
        int32_t *error=cm24_native_file_api.errno_addr();pnsp_cm24.native_last_status=fd;
        if(fd==-1&&error&&*error==17){
#ifdef PNFT_TEMP_OWNER
            if(pnft_cm24_disarm(&pnsp_cm24.lease)){pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();}
#endif
            /* The exclusive open made no mutation and retained no fd. Keep
             * the existing temporary and original target intact; a later
             * explicit Save As to a different name is still admissible.
             * Unknown open/close/release results remain terminal below. */
            release_and_resume();return failed(PNSP_TEMP,0);
        }
        pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();
    }
    pnsp_cm24.temp_reserved=1;
#ifdef PNFT_TEMP_OWNER
    if(pnft_cm24_bind(&pnsp_cm24.lease,fd)){pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();}
#else
    pnsp_cm24.native_last_status=cm24_native_file_api.close(fd);
    if(pnsp_cm24.native_last_status){pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();}
#endif
    release_and_resume();
#ifndef PNFT_TEMP_OWNER
    pnsp_staging.reservation_released=1;
#endif
    pnsp_staging.serialization_without_lease=!pnsp_cm24.lease.active&&pnsp_cm24.logger.state==4;
    pnsp_cm24.stage=4;pnsp_cm24.serialization_called=1;
    pnsp_cm24.serializer_status=pn34_original_save(document,pnsp_cm24.paths.temporary);
    pnsp_serializer.dirty_native_return=((volatile uint32_t *)document)[4];
    ((volatile uint32_t *)document)[4]=pnsp_cm24.previous_modified;
    pnsp_serializer.dirty_after_restore=((volatile uint32_t *)document)[4];
    if(pnsp_cm24.serializer_status!=1||pnsp_cm24.native_error_bits){
        pnsp_cm24.result=PNSP_SERIALIZE;
#ifdef PNSP_RETRY_CLEANUP
        if(pnsp_cm24_retryable_serializer())return cleanup_serializer_oom();
#endif
        if(pnsp_cm24.native_error_bits)pnsp_cm24_terminal();
        return failed(PNSP_SERIALIZE,1);
    }
    if(!cwd_stable()){pnsp_cm24.result=PNSP_CWD_CHANGED;pnsp_cm24_terminal();}
    pnsp_staging.observed_new_status=cm24_file_observe(&pnsp_cm24.files,
        pnsp_cm24.paths.temporary,&pnsp_staging.observed_new);
    if(pnsp_staging.observed_new_status){pnsp_cm24.result=PNSP_PUBLISH;pnsp_cm24_terminal();}
    zero(&pnsp_cm24.logger,sizeof(pnsp_cm24.logger));
    zero(&pnsp_cm24.lease,sizeof(pnsp_cm24.lease));publication=1;goto acquire;
publish:
    pnsp_staging.publication_lease_acquired=1;
    pnsp_cm24.stage=5;
    struct pnsv_fingerprint observed;
    pnsp_staging.publication_old_status=cm24_file_io.fingerprint(&pnsp_cm24.files,pnsp_cm24.paths.target,&observed);
    if(pnsp_staging.publication_old_status!=pnsp_staging.original_status||
       (pnsp_staging.original_status==PNSV_OK&&!equal((char *)&observed,(char *)&pnsp_staging.original,sizeof(observed))))
        goto conflict;
    pnsp_staging.publication_new_status=cm24_file_io.fingerprint(&pnsp_cm24.files,pnsp_cm24.paths.temporary,&observed);
    if(pnsp_staging.publication_new_status||!equal((char *)&observed,(char *)&pnsp_staging.observed_new,sizeof(observed)))
        goto conflict;
#ifdef PNFT_TEMP_OWNER
    if(pnft_cm24_drop_descriptor(&pnsp_cm24.lease)){pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();}
    pnsp_staging.reservation_released=1;
#endif
    pnsp_cm24.publication_status=pnsv_publish(&cm24_file_io,&pnsp_cm24.files,
        pnsp_cm24.paths.journal,pnsp_cm24.paths.target);
    if(pnsp_cm24.publication_status){pnsp_cm24.result=PNSP_PUBLISH;pnsp_cm24_terminal();}
    pnsp_cm24.publication_complete=1;pnsp_cm24.stage=6;
#ifdef PNFT_TEMP_OWNER
    if(pnft_cm24_disarm(&pnsp_cm24.lease)){pnsp_cm24.result=PNSP_TEMP;pnsp_cm24_terminal();}
#endif
    release_and_resume();
    FN(int (*)(const char *),0x1005b668u)(filename);
    ((volatile uint32_t *)document)[4]=0;
    pnsp_cm24.stage=7;pnsp_cm24.result=PNSP_OK;pnsp_cm24.busy=0;return 1;
conflict:
    pnsp_cm24.publication_status=PNSV_CONFLICT;pnsp_cm24.result=PNSP_PUBLISH;
    if(pnsp_cm24.files.faulted)pnsp_cm24_terminal();
#ifdef PNFT_TEMP_OWNER
    if(pnft_cm24_drop_descriptor(&pnsp_cm24.lease)||pnft_cm24_disarm(&pnsp_cm24.lease))
        pnsp_cm24_terminal();
    pnsp_staging.reservation_released=1;
#endif
    release_and_resume();return failed(PNSP_PUBLISH,1);
}

/* Public Ndless file calls only. No private OS entry, MMIO or launcher call. */
#include "pn_container_promote.h"
#include "pnsc_transaction.h"
#include "vendor/7zip/Sha256.h"
#include "promotion_expected.h"
typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *,const char *);
extern uint32_t pn_fread(void *,uint32_t,uint32_t,PN_FILE *);
extern uint32_t pn_fwrite(const void *,uint32_t,uint32_t,PN_FILE *);
extern int pn_fclose(PN_FILE *),pn_ferror(PN_FILE *);
extern int pn_mkdir(const char *,int),pn_rename(const char *,const char *);
extern volatile int *pn_errno_addr(void);
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void *,const void *,const char **);
/* The same syscall30 ABI and interrupt restoration as the qualified Launcher:
 * two bounded UTF16 strings plus an explicit DLG descriptor, never ASCII/2args. */
static void message(const char *text) {
    uint16_t title[24],body[160];const char *dialog[]={"DLG",0};
    const char *name="Container staging";uint32_t n=0;
    while(name[n]&&n+1<24){title[n]=(uint8_t)name[n];++n;}title[n]=0;n=0;
    while(text[n]&&n+1<160){body[n]=(uint8_t)text[n];++n;}body[n]=0;
    int mask=pn_control_irqs(0);
    pn_show_dialog(0,title,body,dialog);
    pn_control_irqs(mask);
}
static int same(const uint8_t *a,const uint8_t *b,uint32_t n) {
    uint32_t d=0;while(n--)d|=*a++^*b++;return !d;
}
static PN_FILE *open_read(const char *path,int *absent) {
    volatile int *e=pn_errno_addr();*e=0;
    PN_FILE *f=pn_fopen(path,"rb");*absent=!f&&*e==2;return f;
}
/* EOF and close are part of every success, including the small intent. */
static int small_file(const char *path,const uint8_t *expected,uint32_t n) {
    uint8_t b[128],extra;int absent,ok=1;PN_FILE *f=open_read(path,&absent);
    if(!f)return absent?0:-1;
    for(uint32_t at=0;at<n;) {
        uint32_t k=n-at;if(k>sizeof(b))k=sizeof(b);
        if(pn_fread(b,1,k,f)!=k||!same(b,expected+at,k)){ok=0;break;}at+=k;
    }
    if(ok&&(pn_fread(&extra,1,1,f)||pn_ferror(f)))ok=0;
    if(pn_fclose(f))ok=0;
    return ok?1:-1;
}
static int write_new_owned(const char *path,const uint8_t *data,uint32_t n) {
    /* Called only inside the directory whose mkdir just succeeded. */
    PN_FILE *f=pn_fopen(path,"wb");if(!f)return 0;
    int ok=pn_fwrite(data,1,n,f)==n&&!pn_ferror(f);
    if(pn_fclose(f))ok=0;
    return ok&&small_file(path,data,n)==1;
}
static int probe_rename(void) {
    if(small_file(PNI_PROBE_A,pni_probe_a,sizeof(pni_probe_a))!=1||
       small_file(PNI_PROBE_B,pni_probe_b,sizeof(pni_probe_b))!=1||
       small_file(PNI_PROBE_C,pni_probe_a,sizeof(pni_probe_a))!=0)return 0;
    /* A normal rename must reject an existing target and preserve BOTH files. */
    if(!pn_rename(PNI_PROBE_A,PNI_PROBE_B)||
       small_file(PNI_PROBE_A,pni_probe_a,sizeof(pni_probe_a))!=1||
       small_file(PNI_PROBE_B,pni_probe_b,sizeof(pni_probe_b))!=1)return 0;
    if(pn_rename(PNI_PROBE_A,PNI_PROBE_C)||
       small_file(PNI_PROBE_C,pni_probe_a,sizeof(pni_probe_a))!=1||
       small_file(PNI_PROBE_A,pni_probe_a,sizeof(pni_probe_a))!=0)return 0;
    if(pn_rename(PNI_PROBE_C,PNI_PROBE_A)||
       small_file(PNI_PROBE_A,pni_probe_a,sizeof(pni_probe_a))!=1||
       small_file(PNI_PROBE_C,pni_probe_a,sizeof(pni_probe_a))!=0)return 0;
    return 1;
}
static int32_t intent(void *owner) {
    (void)owner;*pn_errno_addr()=0;
    if(!pn_mkdir(PNI_INTENT_DIR,0700)) {
        if(!write_new_owned(PNI_PROBE_A,pni_probe_a,sizeof(pni_probe_a))||
           !write_new_owned(PNI_PROBE_B,pni_probe_b,sizeof(pni_probe_b))||
           !probe_rename()||
           !write_new_owned(PNI_INTENT_PATH,pni_intent,sizeof(pni_intent)))return 0;
        return 1;
    }
    if(*pn_errno_addr()!=17||small_file(PNI_INTENT_PATH,pni_intent,sizeof(pni_intent))!=1)return 0;
    return probe_rename();
}
static int32_t inspect(void *owner,const char *path) {
    uint8_t *scratch=owner,hash[32],extra;int absent,result=-1;
    PN_FILE *f=open_read(path,&absent);if(!f)return absent?PNI_ABSENT:-1;
    const struct pni_expected *expected=0;struct pnst_identity parsed;
    if(pn_fread(scratch,1,2048,f)!=2048||pn_ferror(f))goto close;
    if(!pnst_validate_header(scratch,2048,pni_new.bytes,pni_new.uuid,pni_new.sectors,&parsed))
        expected=&pni_new;
    else if(PNI_PRESERVE_OLD&&!pnst_validate_header(scratch,2048,pni_old.bytes,pni_old.uuid,pni_old.sectors,&parsed))
        expected=&pni_old;
    if(!expected)goto close;
    CSha256 state;Sha256_Init(&state);Sha256_Update(&state,scratch,2048);
    for(uint32_t at=2048;at<expected->bytes;) {
        uint32_t n=expected->bytes-at;if(n>4096)n=4096;
        if(pn_fread(scratch,1,n,f)!=n||pn_ferror(f))goto close;
        Sha256_Update(&state,scratch,n);at+=n;
    }
    if(pn_fread(&extra,1,1,f)||pn_ferror(f))goto close;
    Sha256_Final(&state,hash);
    if(same(hash,expected->sha256,32))result=expected==&pni_new?PNI_NEW:PNI_OLD;
close:
    if(pn_fclose(f))result=-1;
    return result;
}
static int32_t rename_file(void *owner,const char *a,const char *b) {
    (void)owner;return pn_rename(a,b);
}
int pn_main(int argc,char **argv) {
    (void)argc;(void)argv;
    uint8_t *scratch=pn_malloc(4096);
    if(!scratch){message("No validation memory. No files changed.");return PNI_ARGUMENT;}
    struct pni_report report;struct pni_io io;
    io.intent=intent;io.inspect=inspect;io.rename=rename_file;
    int result=pni_promote(&io,scratch,PNI_PRESERVE_OLD,&report);pn_free(scratch);
    if(!result)message("Exact new container verified. Previous container retained when requested. Start Launcher separately.");
    else message("Promotion incomplete. Keep staging, intent and backup files. No automatic deletion. Review the exact files before retrying.");
    return result;
}

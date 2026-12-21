/* SPDX-License-Identifier: MIT
 * CM-C CAS 3.1, ordinary program. Only existing files opened in rb mode.
 * Reports the observed state. Never starts setup or a system transition.
 */
#include <stdint.h>
#include "pn_container_promote.h"
#include "pnsc_transaction.h"
#include "vendor/7zip/Sha256.h"
typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *,const char *);
extern uint32_t pn_fread(void *,uint32_t,uint32_t,PN_FILE *);
extern int pn_fclose(PN_FILE *),pn_ferror(PN_FILE *),pn_fseek(PN_FILE *,long,int);
extern volatile int *pn_errno_addr(void);
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void *,const void *,const char **);
#include "pn_settings_language.h"
struct expected { uint32_t bytes; uint8_t sha[32]; };
#include "check_expected.h"
#define SCRATCH 16384u
#define DIR "/documents/phoenirvana/"
#define LOADER DIR "launcher-u3-16.tns"
#define PAYLOAD DIR "payload.pncz.tns"
#define INSTALL DIR "si34-promote.tns"
enum state {
    C_MEMORY, C_OS, C_READ, C_UNKNOWN, C_OTHER32, C_OTHER48, C_OTHER64, C_CONFLICT,
    C_EMPTY, C_SETUP, C_MISSING, C_SEED, C_PROGRAM, C_DISK, C_MIXED, C_MATCH, C_COUNT
};
enum file_result { F_ERROR=-1, F_NONE=0, F_MATCH=1, F_DIFFERENT=2 };

static int same(const uint8_t *a,const uint8_t *b,uint32_t n) {
    while(n--)if(*a++!=*b++)return 0;
    return 1;
}
static PN_FILE *open_existing(const char *name,int *result) {
    volatile int *e=pn_errno_addr();
    *e=0;
    PN_FILE *f=pn_fopen(name,"rb");
    *result=(!f&&*e==2)?F_NONE:F_ERROR;
    return f;
}
static int present(const char *name) {
    int r;
    PN_FILE *f=open_existing(name,&r);
    return !f?r:(pn_fclose(f)?F_ERROR:F_MATCH);
}
/* Confirm the first byte at end-1 and EOF at end. No SEEK_END assumption. */
static int length_ok(PN_FILE *f,uint32_t length) {
    uint8_t byte;
    return length&&length<=0x7fffffffu&&!pn_fseek(f,(long)(length-1u),0)&&
        pn_fread(&byte,1,1,f)==1&&!pn_fread(&byte,1,1,f)&&!pn_ferror(f);
}
static int stock_marker(uint8_t *buf) {
    /* Only the package line and length. This does not identify the CPU,
     * running OS code, battery or the physical board. */
    static const uint8_t marker[]="TI-Nspire.tmc 3.10.392 10148382 0\n";
    int r;
    PN_FILE *f=open_existing("/phoenix/install/TI-Nspire.tnc",&r);
    if(!f)return 0;
    int ok=pn_fread(buf,1,sizeof(marker)-1,f)==sizeof(marker)-1&&!pn_ferror(f)&&
        same(buf,marker,sizeof(marker)-1)&&length_ok(f,10149532u);
    return !pn_fclose(f)&&ok;
}
static int check_file(const char *name,const struct expected *spec,uint8_t *buf) {
    int r;
    PN_FILE *f=open_existing(name,&r);
    if(!f)return r;
    CSha256 state;uint8_t hash[32],extra;
    Sha256_Init(&state);
    for(uint32_t left=spec->bytes;left;) {
        uint32_t n=left>SCRATCH?SCRATCH:left;
        if(pn_fread(buf,1,n,f)!=n||pn_ferror(f)){r=F_DIFFERENT;goto close;}
        Sha256_Update(&state,buf,n);left-=n;
    }
    Sha256_Final(&state,hash);
    r=(!pn_fread(&extra,1,1,f)&&same(hash,spec->sha,32))?F_MATCH:F_DIFFERENT;
close:
    if(pn_ferror(f))r=F_ERROR;
    if(pn_fclose(f))r=F_ERROR;
    return r;
}
static enum state setup_state(uint8_t *buf) {
    int a=present(PNI_STAGE),b=present(INTENT),c=present(LOADER),d=present(PAYLOAD);
    if(a<0||b<0||c<0||d<0)return C_READ;
    if(a||b||c||d)return C_CONFLICT;
    int installer=check_file(INSTALL,&expected_install,buf);
    if(installer<0)return C_READ;
    if(installer==F_DIFFERENT)return C_PROGRAM;
    int seed=check_file(PNI_INPUT,&expected_seed,buf);
    if(seed<0)return C_READ;
    if(seed==F_DIFFERENT)return C_SEED;
    if(seed&&installer)return C_SETUP;
    return seed||installer?C_MISSING:C_EMPTY;
}
static enum state observe(uint8_t *buf) {
    if(!stock_marker(buf))return C_OS;
    int r;
    PN_FILE *f=open_existing(PNI_TARGET,&r);
    if(!f)return r==F_NONE?setup_state(buf):C_READ;
    struct pnst_identity id;
    uint32_t len=0;
    if(pn_fread(buf,1,2048,f)==2048&&!pn_ferror(f)) {
        len=pnst_required_bytes(pm_word(buf+20));
        if(!len||pnst_validate_header(buf,2048,len,0,0,&id)||!length_ok(f,len))len=0;
    }
    if(pn_fclose(f))return C_READ;
    if(!len)return C_UNKNOWN;
    if(id.sectors==16384u)return C_OTHER32;
    if(id.sectors==24576u)return C_OTHER48;
    if(id.sectors==32768u)return C_OTHER64;
    if(id.sectors!=8192u||!same(id.uuid,expected_uuid,16))return C_UNKNOWN;
    int launcher=check_file(LOADER,&expected_launcher,buf);
    if(launcher<0)return C_READ;
    if(launcher==F_DIFFERENT)return C_MIXED;
    int payload=check_file(PAYLOAD,&expected_payload,buf);
    if(payload<0)return C_READ;
    if(!launcher&&!payload)return C_DISK;
    return launcher==F_MATCH&&payload==F_MATCH?C_MATCH:C_MIXED;
}
#define NOTE(name,en,zh) case name:return chinese?u##zh:u##en
static const uint16_t *notice(enum state state,int chinese) {
    switch(state){
    NOTE(C_MEMORY,"Not enough memory. Stay in the original OS.","内存不足。请留在原厂系统。");
    NOTE(C_OS,"Cannot confirm the CM CAS 3.1.0.392 package. Stop.","无法确认 CM CAS 3.1.0.392 原厂系统包。请停止。");
    NOTE(C_READ,"File check incomplete. Do not install or start.","文件读取未完成。请勿安装或启动。");
    NOTE(C_UNKNOWN,"A disk exists. Its header or size does not match. Keep it.","发现已有虚拟盘，盘头或容量不匹配。请保留原盘，勿安装或启动。");
    NOTE(C_OTHER32,"A 32 MiB disk exists. Do not use the 16 MiB kit.","已有 32 MiB 虚拟盘。请勿使用 16 MiB 套件。");
    NOTE(C_OTHER48,"A 48 MiB disk exists. Do not use the 16 MiB kit.","已有 48 MiB 虚拟盘。请勿使用 16 MiB 套件。");
    NOTE(C_OTHER64,"A 64 MiB disk exists. Do not use the 16 MiB kit.","已有 64 MiB 虚拟盘。请勿使用 16 MiB 套件。");
    NOTE(C_CONFLICT,"No live disk. Setup or runtime files remain. Check them before installing.","未发现现用盘，但有安装记录、临时盘或运行文件。请先核对，勿覆盖。");
    NOTE(C_EMPTY,"No live disk. Allow over 28 MiB of storage. Check Status and backups.","未发现现用盘。请核对备份及原厂状态页，预留超过 28 MiB 存储空间。");
    NOTE(C_SETUP,"No live disk. Both setup files match. Check backups and allow over 24 MiB free.","未发现现用盘。两件首装文件已核对。请确认备份，还需超过 24 MiB 可用空间。");
    NOTE(C_MISSING,"No live disk. One setup file is missing. Check both named paths.","未发现现用盘。首装文件缺一件。请检查种子和安装程序的位置。");
    NOTE(C_SEED,"No live disk. phoe-seed.tns differs. Do not overwrite it.","未发现现用盘。phoe-seed.tns 不匹配。请勿覆盖。");
    NOTE(C_PROGRAM,"No live disk. si34-promote.tns differs. Do not overwrite it.","未发现现用盘。si34-promote.tns 不匹配。请勿覆盖。");
    NOTE(C_DISK,"16 MiB disk header and length match. Runtime files absent. Do not reinstall.","16 MiB 盘头及长度匹配。未找到两件运行文件。请勿重复首装。");
    NOTE(C_MIXED,"16 MiB disk found. Runtime files incomplete or mismatched. Do not start.","已有 16 MiB 盘。两件运行文件不全或不匹配。请勿启动或重复首装。");
    NOTE(C_MATCH,"16 MiB disk header, length and both runtime files match. No changes made.","16 MiB 盘头、长度及两件运行文件均匹配。本工具未更改文件。");
    default:return u"Check incomplete.";
    }
}
int pn_main(int argc,char **argv) {
    (void)argc;(void)argv;
    uint8_t *buf=pn_malloc(SCRATCH);
    enum state state=buf?observe(buf):C_MEMORY;
    if(buf)pn_free(buf);
    unsigned lang=pm_current_language();
    const uint16_t *src=notice(state,lang==PM_ZH_CN||lang==PM_ZH_TW);
    uint16_t title[24]=u"phoeNirvana 16 MiB",body[160];
    const char *dialog[]={"DLG",0};
    unsigned n=0;
    while(n<159&&src[n]){body[n]=src[n];n++;}
    body[n]=0;
    int mask=pn_control_irqs(0);
    pn_show_dialog(0,title,body,dialog);
    pn_control_irqs(mask);
    return 0;
}

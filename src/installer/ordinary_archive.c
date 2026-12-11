/* Ordinary public Ndless file API only. No unlink, NAND, reboot or Launcher. */
#include "pn_container_archive.h"
#include "pnsc_transaction.h"
#include "vendor/7zip/Sha256.h"
#include "archive_expected.h"
typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *,const char *);
extern uint32_t pn_fread(void *,uint32_t,uint32_t,PN_FILE *);
extern uint32_t pn_fwrite(const void *,uint32_t,uint32_t,PN_FILE *);
extern int pn_fclose(PN_FILE *),pn_ferror(PN_FILE *),pn_fflush(PN_FILE *);
extern int pn_mkdir(const char *,int),pn_rename(const char *,const char *);
extern volatile int *pn_errno_addr(void);
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int,const void *,const void *,const char **);

static int same(const uint8_t *a,const uint8_t *b,uint32_t n) {
    uint32_t d=0;while(n--)d|=*a++^*b++;return !d;
}
static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void put(uint8_t *p,uint32_t value) {
    for(unsigned i=0;i<4;i++){p[i]=(uint8_t)value;value>>=8;}
}
static uint32_t crc(const uint8_t *p,uint32_t n) {
    uint32_t c=0xffffffffu;while(n--){c^=*p++;for(unsigned i=0;i<8;i++)c=(c>>1)^(0xedb88320u&-(c&1));}return ~c;
}
static PN_FILE *open_read(const char *path,int *absent) {
    volatile int *error=pn_errno_addr();*error=0;
    PN_FILE *file=pn_fopen(path,"rb");*absent=!file&&*error==2;return file;
}
static int small_read(const char *path,uint8_t *data,uint32_t bytes) {
    uint8_t extra;int absent;PN_FILE *file=open_read(path,&absent);
    if(!file)return absent?0:-1;
    int ok=pn_fread(data,1,bytes,file)==bytes&&!pn_ferror(file);
    if(ok&&(pn_fread(&extra,1,1,file)||pn_ferror(file)))ok=0;
    if(pn_fclose(file))ok=0;
    return ok?1:-1;
}
static int small_match(const char *path,const uint8_t *expected,uint32_t bytes) {
    uint8_t data[96];if(bytes>sizeof(data))return -1;
    int result=small_read(path,data,bytes);return result==1?(same(data,expected,bytes)?1:-1):result;
}
static int new_owned(const char *path,const uint8_t *data,uint32_t bytes) {
    /* Only called immediately after this invocation successfully mkdir'd its
     * unique directory; an existing directory never authorizes wb. */
    PN_FILE *file=pn_fopen(path,"wb");if(!file)return 0;
    int ok=pn_fwrite(data,1,bytes,file)==bytes&&!pn_ferror(file);
    if(pn_fflush(file)||pn_ferror(file))ok=0;
    if(pn_fclose(file))ok=0;
    return ok&&small_match(path,data,bytes)==1;
}
static int rename_probe(void) {
    if(small_match(PNA_PROBE_A,pna_probe_a,sizeof(pna_probe_a))!=1||
       small_match(PNA_PROBE_B,pna_probe_b,sizeof(pna_probe_b))!=1||
       small_match(PNA_PROBE_C,pna_probe_a,sizeof(pna_probe_a))!=0)return 0;
    if(!pn_rename(PNA_PROBE_A,PNA_PROBE_B)||
       small_match(PNA_PROBE_A,pna_probe_a,sizeof(pna_probe_a))!=1||
       small_match(PNA_PROBE_B,pna_probe_b,sizeof(pna_probe_b))!=1)return 0;
    if(pn_rename(PNA_PROBE_A,PNA_PROBE_C)||
       small_match(PNA_PROBE_C,pna_probe_a,sizeof(pna_probe_a))!=1||
       small_match(PNA_PROBE_A,pna_probe_a,sizeof(pna_probe_a))!=0)return 0;
    if(pn_rename(PNA_PROBE_C,PNA_PROBE_A)||
       small_match(PNA_PROBE_A,pna_probe_a,sizeof(pna_probe_a))!=1||
       small_match(PNA_PROBE_C,pna_probe_a,sizeof(pna_probe_a))!=0)return 0;
    return 1;
}
static int32_t record(void *owner,uint8_t hash[32],uint32_t create) {
    uint8_t data[96];(void)owner;
    if(create) {
        *pn_errno_addr()=0;
        if(!pn_mkdir(PNA_DIRECTORY,0700)) {
            for(unsigned i=0;i<96;i++)data[i]=0;
            put(data,0x31414e50u);put(data+4,1);put(data+8,pna_expected.bytes);
            put(data+12,pna_expected.sectors);
            for(unsigned i=0;i<16;i++){data[16+i]=pna_expected.uuid[i];data[68+i]=pna_nonce[i];}
            for(unsigned i=0;i<32;i++)data[32+i]=hash[i];
            put(data+64,1);put(data+84,crc(data,84));put(data+88,~word(data+84));
            if(!new_owned(PNA_PROBE_A,pna_probe_a,sizeof(pna_probe_a))||
               !new_owned(PNA_PROBE_B,pna_probe_b,sizeof(pna_probe_b))||
               !rename_probe()||!new_owned(PNA_RECORD,data,sizeof(data)))return 0;
            return 1;
        }
        if(*pn_errno_addr()!=17)return 0;
    }
    if(small_read(PNA_RECORD,data,sizeof(data))!=1||word(data)!=0x31414e50u||word(data+4)!=1||
       word(data+8)!=pna_expected.bytes||word(data+12)!=pna_expected.sectors||
       !same(data+16,pna_expected.uuid,16)||word(data+64)!=1||!same(data+68,pna_nonce,16)||
       word(data+84)!=crc(data,84)||word(data+88)!=~word(data+84)||word(data+92)||
       (create&&!same(data+32,hash,32))||!rename_probe())return 0;
    for(unsigned i=0;i<32;i++)hash[i]=data[32+i];
    return 1;
}
static int32_t inspect(void *owner,const char *path,uint8_t hash[32]) {
    uint8_t *scratch=owner,extra;int absent,ok=0;struct pnst_identity identity;
    PN_FILE *file=open_read(path,&absent);if(!file)return absent?0:-1;
    if(pn_fread(scratch,1,2048,file)!=2048||pn_ferror(file)||
       pnst_validate_header(scratch,2048,pna_expected.bytes,pna_expected.uuid,pna_expected.sectors,&identity))goto close;
    CSha256 state;Sha256_Init(&state);Sha256_Update(&state,scratch,2048);
    for(uint32_t at=2048;at<pna_expected.bytes;) {
        uint32_t n=pna_expected.bytes-at;if(n>4096)n=4096;
        if(pn_fread(scratch,1,n,file)!=n||pn_ferror(file))goto close;
        Sha256_Update(&state,scratch,n);at+=n;
    }
    if(pn_fread(&extra,1,1,file)||pn_ferror(file))goto close;
    Sha256_Final(&state,hash);ok=1;
close:
    if(pn_fclose(file))ok=0;
    return ok?1:-1;
}
static int32_t move(void *owner,const char *from,const char *to) {
    (void)owner;return pn_rename(from,to);
}
static void message(const char *text) {
    uint16_t title[32],body[160];const char *dialog[]={"DLG",0};
    const char *name=PNA_RESTORE?"Restore container":"Archive container";unsigned n=0;
    while(name[n]&&n+1<32){title[n]=(uint8_t)name[n];n++;}title[n]=0;n=0;
    while(text[n]&&n+1<160){body[n]=(uint8_t)text[n];n++;}body[n]=0;
    int mask=pn_control_irqs(0);pn_show_dialog(0,title,body,dialog);pn_control_irqs(mask);
}
int pn_main(int argc,char **argv) {
    (void)argc;(void)argv;uint8_t *scratch=pn_malloc(4096);
    if(!scratch){message("No validation memory. Container unchanged.");return PNA_ARGUMENT;}
    struct pna_io io;struct pna_report report;
    io.inspect=inspect;io.record=record;io.rename=move;
    int result=pna_move(&io,scratch,PNA_ARCHIVE,PNA_RESTORE,&report);pn_free(scratch);
    if(!result)message(PNA_RESTORE?"Original container restored and fully verified. Existing programs and other backups retained.":
        "Current container archived and fully verified in its unique Documents folder. Existing programs and earlier backups retained.");
    else message("Archive/restore incomplete. Keep the container, archive folder and record. No file is deleted. Retry only after reviewing these files.");
    return result;
}

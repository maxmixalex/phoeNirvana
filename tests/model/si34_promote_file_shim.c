/* Test boundary only: host ordinary file calls stand in for public Ndless ABI.
 * It is never linked into an ARM PRG or a filesystem/model acceptance claim. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef PNI_COMPACT_SEED
#include "seed_paths.h"
static int work_removed;
#endif
static const char *root,*fault;static char active[256];
static int irq_mask=7,dialogs;
static void path(char *out,const char *p) { snprintf(out,4096,"%s%s",root,p); }
FILE *pn_fopen(const char *p,const char *mode) {
    char file[4096];path(file,p);snprintf(active,sizeof(active),"%s",p);
    if(!strcmp(fault,"backup-read")&&!strcmp(p,"/phoe-os.previous.pnsc.tns"))abort();
    if(!strcmp(fault,"open-error")&&!strcmp(p,"/documents/phoe-os.pnsc.tns")){errno=EACCES;return NULL;}
    return fopen(file,mode);
}
uint32_t pn_fread(void *p,uint32_t a,uint32_t b,FILE *f) {return (uint32_t)fread(p,a,b,f);}
uint32_t pn_fwrite(const void *p,uint32_t a,uint32_t b,FILE *f) {
    if(!strcmp(fault,"low-space")&&strstr(active,"/volume.tns")&&ftell(f)>=16384){
        errno=ENOSPC;return 0;
    }
    return (uint32_t)fwrite(p,a,b,f);
}
int pn_fclose(FILE *f) {int n=fclose(f);return !strcmp(fault,"close-error")&&!strcmp(active,"/documents/phoe-os.pnsc.tns")?-1:n;}
int pn_ferror(FILE *f) {return !strcmp(fault,"read-error")&&!strcmp(active,"/documents/phoe-os.pnsc.tns")?1:ferror(f);}
int pn_mkdir(const char *p,int mode) {
    char file[4096];path(file,p);
#ifdef PNI_COMPACT_SEED
    if(!strcmp(fault,"mkdir-reacquire")&&work_removed&&!strcmp(p,PNI_WORK)){
        /* A competing owner wins the gap after the empty-directory removal.
         * Real mkdir must then refuse reacquisition before installer writes. */
        if(mkdir(file,(unsigned)mode))abort();
        path(file,PNI_STAGE);FILE *stage=fopen(file,"wb");
        if(!stage||fputs("competing stage",stage)==EOF||fclose(stage))abort();
        path(file,PNI_WORK "/foreign.tns");FILE *extra=fopen(file,"wb");
        if(!extra||fputs("competing owner",extra)==EOF||fclose(extra))abort();
        path(file,p);return mkdir(file,(unsigned)mode);
    }
#endif
    return mkdir(file,(unsigned)mode);
}
int pn_rmdir(const char *p) {
    char file[4096];path(file,p);int result=rmdir(file);
#ifdef PNI_COMPACT_SEED
    if(!result&&!strcmp(p,PNI_WORK))work_removed=1;
#endif
    return result;
}
int pn_rename(const char *a,const char *b) {
    char from[4096],to[4096];struct stat st;path(from,a);path(to,b);
    if(strcmp(fault,"overwrite")&&!stat(to,&st)){errno=EEXIST;return -1;}
    int n=rename(from,to);
    if(!n&&((!strcmp(fault,"backup-after")&&!strcmp(b,"/phoe-os.previous.pnsc.tns"))||
           (!strcmp(fault,"promote-after")&&!strcmp(b,"/phoe-os.pnsc")))){errno=EIO;return -1;}
    return n;
}
volatile int *pn_errno_addr(void) {return &errno;}
void *pn_malloc(uint32_t n) {return !strcmp(fault,"memory")?NULL:malloc(n);}
void pn_free(void *p) {free(p);}
int pn_control_irqs(int mask) {int previous=irq_mask;irq_mask=mask;return previous;}
void pn_show_dialog(int kind,const void *title,const void *body,const char **descriptor) {
    const uint16_t *t=title,*b=body;const char *expected="phoeNirvana";
    if(kind||irq_mask||!descriptor||!descriptor[0]||strcmp(descriptor[0],"DLG")||descriptor[1])abort();
    unsigned n=0;for(;expected[n];++n)if(t[n]!=(uint8_t)expected[n])abort();
    if(t[n])abort();
    n=0;while(n<160&&b[n]){if(b[n]>127)abort();++n;}
    if(!n||n==160)abort();
    ++dialogs;
}
extern int pn_main(int,char **);
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    root=argv[1];fault=argv[2];int result=pn_main(0,NULL);
    if(dialogs!=1||irq_mask!=7)abort();
    printf("%d\n",result);return 0;
}

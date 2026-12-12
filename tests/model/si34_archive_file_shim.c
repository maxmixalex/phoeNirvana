/* Host file ABI substitute for component fault injection only. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
static const char *root,*fault;static char active[256];
static int irq_mask=7,dialogs,moved,current_opens;
static void path(char *out,const char *p){snprintf(out,4096,"%s%s",root,p);}
FILE *pn_fopen(const char *p,const char *mode) {
    char file[4096];path(file,p);snprintf(active,sizeof(active),"%s",p);
    if(!strcmp(p,"/phoe-os.pnsc")&&mode[0]=='r') {
        current_opens++;
        if(!strcmp(fault,"open-error")){errno=EACCES;return NULL;}
        if(!strcmp(fault,"mutate-before-second-read")&&current_opens==2) {
            FILE *changed=fopen(file,"r+b");if(!changed)abort();
            if(fseek(changed,4096,SEEK_SET)||fputc(0xfe,changed)==EOF||fclose(changed))abort();
        }
    }
    return fopen(file,mode);
}
uint32_t pn_fread(void *p,uint32_t a,uint32_t b,FILE *f){return (uint32_t)fread(p,a,b,f);}
uint32_t pn_fwrite(const void *p,uint32_t a,uint32_t b,FILE *f){return (uint32_t)fwrite(p,a,b,f);}
int pn_fflush(FILE *f){int rc=fflush(f);return !strcmp(fault,"flush-error")?-1:rc;}
int pn_fclose(FILE *f){int rc=fclose(f);return !strcmp(fault,"close-error")&&!strcmp(active,"/phoe-os.pnsc")?-1:rc;}
int pn_ferror(FILE *f){return ((!strcmp(fault,"read-error")&&!strcmp(active,"/phoe-os.pnsc"))||
    (!strcmp(fault,"post-read-error")&&moved&&strstr(active,"container.pnsc.tns")))?1:ferror(f);}
int pn_mkdir(const char *p,int mode){char file[4096];path(file,p);return mkdir(file,(unsigned)mode);}
int pn_rename(const char *a,const char *b) {
    char from[4096],to[4096];struct stat st;path(from,a);path(to,b);
    int archive=!strcmp(a,"/phoe-os.pnsc"),restore=!strcmp(b,"/phoe-os.pnsc");
    if((archive||restore)&&!strcmp(fault,"rename-before")){errno=EIO;return -1;}
    if(archive&&!strcmp(fault,"destination-race")) {
        FILE *foreign=fopen(to,"wb");if(!foreign)abort();fputs("foreign occupant",foreign);if(fclose(foreign))abort();
    }
    if(strcmp(fault,"overwrite")&&!stat(to,&st)){errno=EEXIST;return -1;}
    int rc=rename(from,to);
    if(!rc&&(archive||restore))moved=1;
    if(!rc&&((archive&&!strcmp(fault,"rename-after"))||(restore&&!strcmp(fault,"restore-after")))){errno=EIO;return -1;}
    return rc;
}
volatile int *pn_errno_addr(void){return &errno;}
void *pn_malloc(uint32_t n){return !strcmp(fault,"memory")?NULL:malloc(n);}
void pn_free(void *p){free(p);}
int pn_control_irqs(int mask){int previous=irq_mask;irq_mask=mask;return previous;}
void pn_show_dialog(int kind,const void *title,const void *body,const char **descriptor) {
    const uint16_t *t=title,*b=body;const char *expected="phoeNirvana";
    if(kind||irq_mask||!descriptor||!descriptor[0]||strcmp(descriptor[0],"DLG")||descriptor[1])abort();
    unsigned n=0;
    for(;expected[n];n++)if(t[n]!=(uint8_t)expected[n]) {
        fprintf(stderr,"archive dialog title mismatch at %u: got U+%04X, expected U+%04X\n",
                n,(unsigned)t[n],(unsigned)(uint8_t)expected[n]);
        abort();
    }
    if(t[n])abort();
    n=0;while(n<160&&b[n]){if(b[n]>127)abort();n++;}if(!n||n==160)abort();dialogs++;
}
extern int pn_main(int,char **);
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    root=argv[1];fault=argv[2];int result=pn_main(0,NULL);
    if(dialogs!=1||irq_mask!=7)abort();
    printf("%d\n",result);return 0;
}

/* SPDX-License-Identifier: MIT
 * Exact CM24 original browser UI with bounded same-volume clipboard payloads.
 * The ordinary document/application clipboard and its memory guards remain
 * original. A small native clipboard MIME record invalidates our selection
 * whenever another application replaces the native clipboard.
 */
#include "pn_browser_copy.h"
#include "pn_browser_cm24.h"
#include "../save_service/cm24_file_io.h"
#include "../save_service/cm24_namespace.h"
#include "../lifecycle/cm24_fs_sync.h"
#include "../lifecycle/cm24_log_pause.h"
#include "../nest/pn_nest_native_cm24.h"
#include "../nest/pn_nest.h"
#include "../power/cm24_native_battery.h"

#define FN(type,address) ((type)(uintptr_t)(address))
#define ARM __attribute__((target("arm")))
#define CUT 0x7dcu
#define COPY 0x7ddu
#define PASTE 0x7deu
extern uint32_t pnsi_sectors;
extern int pnbc_original_enabled(uint32_t,uint32_t);
extern void pnbc_original_command(uint32_t,uint32_t);
static struct pnbc_selection selected;
static struct pnbc_work work;
static struct pnns_cm24_lease lease;
static struct pnlog_cm24_receipt logger;
static struct pnfs_cm24_receipt sync_receipt;
static uint32_t cursor[0x134/4];
static char pattern[256];
struct pnbc_native_report {
    uint32_t active,attempts,lower_calls,lower_expected,polls,cursor_index,cursor_open,uncertain;
    int32_t lower_status,result;
};
struct pnbc_native_report pnbc_native_cm24;
static const uint16_t format[]=u"phoe/file-reference";
static uint32_t word(uint32_t p){return *(const volatile uint32_t *)(uintptr_t)p;}
static void zero(void*p,uint32_t n){uint8_t*q=p;while(n--)*q++=0;}
static void copy(void*a,const void*b,uint32_t n){uint8_t*p=a;const uint8_t*q=b;while(n--)*p++=*q++;}
static uint32_t length(const char*s){uint32_t n=0;if(!s)return 256;while(n<256&&s[n])++n;return n;}
static int ram(uint32_t p,uint32_t n){return !(p&3u)&&p>=0x10000000u&&p<=0x12000000u-n;}
static int text_ram(uint32_t p){return p>=0x10000000u&&p<=0x11ffff00u;}
static int documents(char out[256]){
    const char*docs=FN(const char*(*)(void),0x100219c0u)();uint32_t n=length(docs);
    if(n==256)return PNBC_INVALID;
    while(n>1&&docs[n-1]=='/')--n;
    copy(out,docs,n);out[n]=0;return pnbc_path(out,1)?(int)n:PNBC_INVALID;
}
static uint32_t browser(void){
    uint32_t root=word(0x113d0eccu);if(!ram(root,0x6e8))return 0;
    uint32_t frame=word(root+0x6e4);if(!ram(frame,0x20))return 0;
    uint32_t b=word(frame+0x10);return ram(b,0x3c0)&&word(b)==0x10b8b3e4u?b:0;
}
static int common(uint32_t b,uint32_t command){
    if(!b||b!=browser()||pnbc_native_cm24.active||pnnest_native_cm24.active||word(b+0x364)||word(b+0x37c)||
       FN(uint32_t(*)(void),0x1004b704u)())return 0;
    if(FN(uint32_t(*)(uint32_t),0x1030dfb8u)(b)||
       !FN(uint32_t(*)(uint32_t,uint32_t),0x1030bf10u)(b,command))return 0;
    return 1;
}
static int held(void){
    if(!pnbc_native_cm24.active)return 0;
    if(!lease.active||lease.release_fault||lease.teardown_transferred||!lease.task||
       lease.task!=word(0x1149a060u)||lease.task!=word(0x1149a068u)||
       lease.task!=FN(uint32_t(*)(void),0x10429b58u)()||!lease.mount||!lease.drive||!lease.table)return PNBC_BUSY;
    return 0;
}
static int native_path(char out[256],const char*p,int wildcard){
    uint32_t n=length(p);if(!n||n>253u-(wildcard?4u:0u)||p[0]!='/')return PNBC_LIMIT;
    out[0]='A';out[1]=':';
    for(uint32_t i=0;i<=n;i++)out[i+2]=p[i]=='/'?'\\':p[i];
    if(wildcard)copy(out+n+2,"\\*.*",5);return 0;
}
static int stat_path(const char*p,struct pnbc_stat*out){
    char path[256];int rc=held();if(rc)return rc;if((rc=native_path(path,p,0)))return rc;
    uint8_t attr=0;int32_t r=FN(int32_t(*)(uint8_t*,const char*),0x104cca6cu)(&attr,path);
    if((rc=held()))return rc;if(r)return r==-3024?PNBC_ABSENT:PNBC_IO;
    if(attr&14u)return PNBC_INVALID;
    uint32_t kind=attr&16u?PNBC_DIRECTORY:PNBC_FILE;
    struct cm24_nuc_stat st;
    int root=p[0]=='/'&&!p[1];
    if(root){
        /* The original POSIX stat is a findfirst wrapper and fails on A:\.
         * The browser never selects that root as a payload. Its ancestor
         * check needs only type, volume and actual REL object identity. */
        int32_t drive=FN(int32_t(*)(void),0x104952e4u)();
        if(held()||drive!=0||kind!=PNBC_DIRECTORY)return PNBC_IO;
        zero(&st,sizeof st);st.dev=(uint16_t)drive;st.mode=0x4000u;
    }else{
        r=cm24_native_file_api.stat(p,&st);
        if((rc=held()))return rc;if(r)return PNBC_IO;
    }
    if((st.mode&0xf000u)!=(kind==PNBC_DIRECTORY?0x4000u:0x8000u))return PNBC_IO;
    {
        /* The original POSIX stat writes ino=0 for files and directories.
         * Resolve the actual REL object under the same namespace lease so a
         * changed file object cannot hide behind unchanged size/time.
         * The exact-path lookup returns its directory entry's object number,
         * not a cursor or generation. Keep every other metadata check too. */
        if(!pnbc_native_cm24.active||!ram(lease.volume,0x70)||
           word(lease.drive+8)!=lease.volume||word(lease.drive+0x14)!=lease.task||
           word(lease.drive+0x18)!=1u)return PNBC_BUSY;
        r=FN(int32_t(*)(const char*,uint32_t,char*),0x104cf76cu)(p,1,path);
        if(held()||r||path[0]!='\\'||length(path)==256)return PNBC_IO;
        uint32_t attributes=0,object=0;
        r=FN(int32_t(*)(uint32_t,const char*,uint32_t*,uint32_t*),0x104d4478u)
            (lease.volume,path,&attributes,&object);
        if(held()||r||object<2u||
           (attributes&0x3000u)!=(kind==PNBC_DIRECTORY?0x1000u:0u)||
           (root&&(path[1]||object!=2u)))return PNBC_IO;
        st.ino=object;
    }
    *out=(struct pnbc_stat){kind,st.dev,st.ino,st.mode,st.bytes,st.mtime,st.ctime};return 0;
}
ARM void pnbc_cm24_directory_event(uint32_t kind,int32_t status){
    if(!pnbc_native_cm24.active||held())return;
    ++pnbc_native_cm24.lower_calls;
    pnbc_native_cm24.lower_status=kind==pnbc_native_cm24.lower_expected?status:PNBC_IO;
}
static int valid_cursor(void){
    return cursor[0x124/4]==lease.mount&&cursor[0x12c/4]==word(lease.mount+0x1c)&&
        ram(cursor[0x128/4],0x368);
}
static int scan_result(int32_t native,uint32_t before){
    if(held()||pnbc_native_cm24.lower_calls!=before+1)return PNBC_IO;
    if(!native)return !pnbc_native_cm24.lower_status&&valid_cursor()?0:PNBC_IO;
    return native==-3024&&pnbc_native_cm24.lower_status==18?PNBC_ABSENT:PNBC_IO;
}
static int close_cursor(void){
    if(!pnbc_native_cm24.cursor_open)return 0;
    if(held()||!valid_cursor()){pnbc_native_cm24.uncertain=1;return PNBC_IO;}
    int32_t native=FN(int32_t(*)(void*),0x10496850u)(cursor);
    if(native||held()){pnbc_native_cm24.uncertain=1;return PNBC_IO;}
    pnbc_native_cm24.cursor_open=0;pnbc_native_cm24.lower_expected=0;return 0;
}
static int cursor_directory(const char*p){
    uint32_t n=length(p);if(!n||n>249u||pattern[0]!='A'||pattern[1]!=':')return 0;
    for(uint32_t i=0;i<n;i++)if(pattern[i+2]!=(p[i]=='/'?'\\':p[i]))return 0;
    return pattern[n+2]=='\\'&&pattern[n+3]=='*'&&pattern[n+4]=='.'&&
        pattern[n+5]=='*'&&!pattern[n+6];
}
static int poll(void){
    int rc=held();if(rc)return rc;
    FN(void(*)(void),0x10338ee4u)();
    /* Original fresh ADC command at admission, every 64 bounded chunks, and
     * explicitly again before publication. This never treats USB as power. */
    if(!(pnbc_native_cm24.polls++&63u)){
        rc=pnnest_cm24_power_poll();if(rc)return rc==PNNEST_LOW_BATTERY?PNBC_POWER:PNBC_IO;
    }
    return 0;
}
static int next(const char*p,uint32_t index,char name[256],struct pnbc_stat*out){
    int rc=held();if(rc)return rc;
    /* Keep one cursor only. Consecutive siblings are linear; returning from a
     * child or requesting another ordinal reopens and checks the exact path.
     * The retained pattern is never reused as attributes/mkdir scratch. */
    if(!pnbc_native_cm24.cursor_open||!cursor_directory(p)||
       pnbc_native_cm24.cursor_index==UINT32_MAX||index!=pnbc_native_cm24.cursor_index+1u){
        if((rc=close_cursor()))return rc;if((rc=native_path(pattern,p,1)))return rc;
        zero(cursor,sizeof cursor);uint32_t before=pnbc_native_cm24.lower_calls;
        pnbc_native_cm24.lower_expected=1;
        int32_t native=FN(int32_t(*)(void*,const char*),0x1049691cu)(cursor,pattern);
        pnbc_native_cm24.cursor_open=!native;pnbc_native_cm24.cursor_index=0;
        rc=scan_result(native,before);pnbc_native_cm24.lower_expected=0;
    }
    while(!rc&&pnbc_native_cm24.cursor_index<index){
        if((rc=poll()))break;uint32_t before=pnbc_native_cm24.lower_calls;
        pnbc_native_cm24.lower_expected=2;
        int32_t native=FN(int32_t(*)(void*),0x104968bcu)(cursor);
        rc=scan_result(native,before);pnbc_native_cm24.lower_expected=0;
        if(!rc)++pnbc_native_cm24.cursor_index;
    }
    if(!rc){const char*n=(const char*)cursor+13;uint32_t k=length(n);
        if(!k||k==256)rc=PNBC_IO;else copy(name,n,k+1);}
    if(!rc){uint32_t n=length(p),k=length(name);
        if(n+1+k>253)rc=PNBC_LIMIT;
        else{char path[256];copy(path,p,n);path[n++]='/';copy(path+n,name,k+1);rc=stat_path(path,out);}}
    if(rc){int closed=close_cursor();if(closed)return closed;}
    return rc;
}
static int32_t open_file(const char*p,uint32_t create){
    if(held())return -1;return cm24_native_file_api.open(p,create?0x32u:0x01u,0600u);
}
static int32_t read_file(int32_t fd,void*p,uint32_t n){if(held())return -1;return cm24_native_file_api.read(fd,p,n);}
static int32_t write_file(int32_t fd,const void*p,uint32_t n){if(held())return -1;return cm24_native_file_api.write(fd,p,n);}
static int close_file(int32_t fd){
    int rc=held();if(!rc)rc=cm24_native_file_api.close(fd)?PNBC_IO:held();
    if(rc)pnbc_native_cm24.uncertain=1;return rc;
}
static int mkdir_path(const char*p){
    char path[256];int rc=poll();if(rc)return rc;if((rc=native_path(path,p,0)))return rc;
    int32_t r=FN(int32_t(*)(const char*),0x104cbfdcu)(path);if(held())return PNBC_IO;
    return !r?0:r==-3025?PNBC_CONFLICT:PNBC_IO;
}
static int rename_path(const char*a,const char*b){
    pnbc_native_cm24.polls=0;int rc=poll();if(rc)return rc;
    int32_t r=cm24_native_file_api.rename(a,b);if(held())return PNBC_IO;
    if(!r)return 0;int32_t*e=cm24_native_file_api.errno_addr();return e&&*e==17?PNBC_CONFLICT:PNBC_IO;
}
static int sync_fs(void){
    int rc=held();if(!rc)rc=pnfs_cm24_sync(&sync_receipt)?PNBC_IO:held();
    if(rc)pnbc_native_cm24.uncertain=1;return rc;
}
static int cleanup_ready(void){
    if(!pnbc_native_cm24.active||work.active!=2||work.published||
       pnbc_native_cm24.uncertain||held())return PNBC_IO;
    int rc=close_cursor();if(rc)return rc;
    pnbc_native_cm24.polls=0;rc=poll();return rc?rc:held();
}
static int remove_owned(const char*p,uint32_t kind){
    uint32_t n=length(work.stage),m=length(p);
    if(!n||n==256||m==256||m<n||(kind!=PNBC_FILE&&kind!=PNBC_DIRECTORY))return PNBC_INVALID;
    for(uint32_t i=0;i<n;i++)if(p[i]!=work.stage[i])return PNBC_INVALID;
    if(p[n]&&p[n]!='/')return PNBC_INVALID;
    if(p[n]&&!pnbc_path(p+n+1,0))return PNBC_INVALID;
    int rc=cleanup_ready();if(rc)return rc;
    struct pnbc_stat st;rc=stat_path(p,&st);if(rc)return rc;
    if(st.kind!=kind)return PNBC_CHANGED;
    int32_t native;
    if(kind==PNBC_DIRECTORY){
        char path[256];if((rc=native_path(path,p,0)))return rc;
        if(word(0x114cc29cu+16u*4u)!=0x104cc1a4u)return PNBC_IO;
        native=FN(int32_t(*)(const char*),0x104cc1a4u)(path);
    }else native=cm24_native_file_api.unlink(p);
    if(held()||native)return PNBC_IO;
    rc=stat_path(p,&st);return rc==PNBC_ABSENT?0:PNBC_IO;
}
static int space(uint32_t bytes,uint32_t files,uint32_t dirs){
    if(held()||files+dirs>PNBC_ENTRIES||!pnsi_sectors||pnsi_sectors>32768u||
       word(lease.mount)!=0x114cc29cu||lease.handle>65535u||
       *(volatile uint16_t*)(uintptr_t)(lease.mount+0x16)!=lease.handle||
       *(volatile uint16_t*)(uintptr_t)(lease.drive+0x21c)!=lease.handle||
       word(0x114cc29cu+23u*4u)!=0x104caed4u||FN(int32_t(*)(void),0x104952e4u)())return PNBC_IO;
    uint8_t spc=0;uint16_t bps=0;uint32_t available=0,total=0;
    int32_t r=FN(int32_t(*)(uint16_t,uint8_t*,uint16_t*,uint32_t*,uint32_t*),0x104caed4u)
        ((uint16_t)lease.handle,&spc,&bps,&available,&total);
    if(r||held())return PNBC_IO;
    uint32_t unit=(uint32_t)spc*bps;
    if(!spc||spc>128u||(spc&(spc-1))||bps<512u||bps>4096u||(bps&(bps-1))||unit>65536u||!total||available>total)return PNBC_IO;
    uint32_t shift=31u-(uint32_t)__builtin_clz(unit);
    if(total>(pnsi_sectors*2048u>>shift))return PNBC_IO;
    uint32_t reserve=32768u>>shift;if(reserve<16u)reserve=16u;
    uint32_t need=(bytes>>shift)+!!(bytes&(unit-1))+3u*files+4u*dirs+reserve;
    return need<=available?0:PNBC_SPACE;
}
static const struct pnbc_api api={stat_path,next,open_file,read_file,write_file,close_file,mkdir_path,rename_path,sync_fs,poll,space,
    cleanup_ready,remove_owned};
static int selection(uint32_t b,char path[256]){
    int32_t index=(int32_t)word(b+0x374);if(index<=0)return PNBC_INVALID;
    if(!FN(uint32_t(*)(uint32_t),0x10310374u)(b))return PNBC_INVALID;
    uint32_t item=FN(uint32_t(*)(uint32_t,void*),0x105fb58cu)(b,0),container=word(b+0x378);
    if(!ram(item,28)||!ram(container,24)||!text_ram(word(item))||!ram(word(container+20),4))return PNBC_INVALID;
    const char*name=(const char*)(uintptr_t)word(item);uint32_t n=length(name);
    if(!n||n==256||!pnbc_path(name,0))return PNBC_INVALID;
    for(uint32_t i=0;i<n;i++)if(name[i]=='/')return PNBC_INVALID;
    char relative[256];zero(relative,sizeof relative);
    if(FN(int32_t(*)(uint32_t,uint32_t,void*,char*),0x103249b0u)(word(container+20),item,0,relative)!=1)return PNBC_INVALID;
    uint32_t p=length(relative);if(p==256||(p&&relative[p-1]!='/')||p+n>=256)return PNBC_LIMIT;
    copy(relative+p,name,n+1);int dn=documents(path);if(dn<0)return dn;uint32_t d=(uint32_t)dn;
    if(!pnbc_path(relative,0)||d+1+p+n>253)return PNBC_LIMIT;
    path[d++]='/';copy(path+d,relative,p+n+1);return 0;
}
static int destination(uint32_t b,char path[256]){
    int32_t index=(int32_t)word(b+0x374);if(index<0)return PNBC_INVALID;
    int dn=documents(path);if(dn<0)return dn;uint32_t n=(uint32_t)dn;
    if(!index)return 0;
    char relative[256];uint32_t item=FN(uint32_t(*)(uint32_t,void*),0x105fb58cu)(b,0),container=word(b+0x378);
    if(!ram(item,28)||!ram(container,24)||!ram(word(container+20),4))return PNBC_INVALID;
    zero(relative,sizeof relative);
    if(FN(int32_t(*)(uint32_t,uint32_t,void*,char*),0x103249b0u)(word(container+20),item,0,relative)!=1)return PNBC_INVALID;
    uint32_t p=length(relative);if(p==256)return PNBC_LIMIT;
    if(word(item+4)){
        if(!text_ram(word(item)))return PNBC_INVALID;const char*name=(const char*)(uintptr_t)word(item);uint32_t k=length(name);
        if(k==256||p+k>=256)return PNBC_LIMIT;copy(relative+p,name,k+1);p+=k;
    }else if(p&&relative[p-1]=='/')relative[--p]=0;
    if(!p)return 0;if(!pnbc_path(relative,0)||n+1+p>253)return PNBC_LIMIT;
    path[n++]='/';copy(path+n,relative,p+1);return 0;
}
static int clipboard_valid(void){
    uint32_t*data=0;int32_t n=FN(int32_t(*)(void*,const uint16_t*),0x105edfa0u)(&data,format);
    return selected.mode&&n==12&&ram((uint32_t)(uintptr_t)data,12)&&data[0]==0x42434e50u&&
        data[1]==selected.generation&&data[2]==selected.mode;
}
static int clipboard_set(void){
    uint32_t data[3]={0x42434e50u,selected.generation,selected.mode};
    FN(int32_t(*)(void),0x105ee2f8u)();
    int32_t rc=FN(int32_t(*)(const void*,uint32_t,const uint16_t*),0x105ee21cu)(data,sizeof data,format);
    if(rc||!clipboard_valid()){selected.mode=0;return PNBC_IO;}return 0;
}
struct pnbc_power_text { const char*locale;const uint16_t*title,*body; };
static const struct pnbc_power_text*power_text(const char*locale){
    /* These are the locales retained by the exact CM24 system resources.
     * PNBC_POWER also covers unavailable or busy voltage readings: it must
     * not tell the user that an unverified sample proved a low battery. */
    static const struct pnbc_power_text text[]={
        {"en",u"File operation",u"Battery low or unavailable.\nYour file has been kept."},
        {"en_GB",u"File operation",u"Battery low or unavailable.\nYour file has been kept."},
        {"da",u"Filhandling",u"Lavt eller ukendt batteriniveau.\nFilen er bevaret."},
        {"de",u"Dateivorgang",u"Akku schwach oder nicht lesbar.\nDie Datei bleibt erhalten."},
        {"es",u"Operación de archivo",u"Batería baja o sin lectura.\nEl archivo se ha conservado."},
        {"fi",u"Tiedostotoiminto",u"Akun varausta ei voi lukea tai se on vähissä.\nTiedosto on tallessa."},
        {"fr",u"Opération sur le fichier",u"Batterie faible ou non lisible.\nVotre fichier est conservé."},
        {"it",u"Operazione sul file",u"Batteria scarica o non leggibile.\nIl file è stato conservato."},
        {"nl",u"Bestandsbewerking",u"Batterij bijna leeg of niet leesbaar.\nHet bestand is behouden."},
        {"nl_BE",u"Bestandsbewerking",u"Batterij bijna leeg of niet leesbaar.\nHet bestand is behouden."},
        {"no",u"Filhandling",u"Lavt eller ukjent batterinivå.\nFilen er beholdt."},
        {"pt",u"Operação de ficheiro",u"Bateria fraca ou sem leitura.\nO ficheiro foi mantido."},
        {"sv",u"Filåtgärd",u"Batterinivån är låg eller okänd.\nFilen finns kvar."},
        {"zh_CN",u"文件操作",u"电量不足或暂时无法读取。\n原文件已保留。"},
        {"zh_TW",u"檔案操作",u"電量不足或暫時無法讀取。\n原始檔案已保留。"}
    };
    if(locale)for(uint32_t i=0;i<sizeof text/sizeof text[0];i++){
        const char*a=locale,*b=text[i].locale;while(*a&&*a==*b){++a;++b;}
        if(!*a&&!*b)return &text[i];
    }
    return &text[0];
}
static void status(int rc){
    if(!rc)return;const char*l=FN(const char*(*)(void),0x10061c3cu)();int zh=l&&l[0]=='z'&&l[1]=='h';
    const uint16_t*body,*title=zh?u"文件操作":u"File operation";
    if(rc==PNBC_CONFLICT)body=zh?u"已存在同名文件。":u"A file with this name already exists.";
    else if(rc==PNBC_CHANGED)body=zh?u"原文件已更改，请重新选择。":u"The source changed. Select it again.";
    else if(rc==PNBC_SPACE)body=zh?u"存储空间不足。原文件已保留。":u"Not enough storage. The source is kept.";
    else if(rc==PNBC_POWER){const struct pnbc_power_text*t=power_text(l);title=t->title;body=t->body;}
    else if(rc==PNBC_LIMIT)body=zh?u"文件夹层级或名称过长。原文件已保留。":u"The folder depth or path is too long. The source is kept.";
    else if(rc==PNBC_INVALID)body=zh?u"无法粘贴到此位置。":u"Cannot paste here.";
    else body=work.published?(zh?u"文件已移到目标位置。请检查文件。":u"The file reached its destination. Please check it."):
        (zh?u"操作未完成。原文件已保留。":u"The operation did not finish. The source is kept.");
    static const char id[]="DLG PHOE - File operation";const uint32_t cfg[2]={(uint32_t)(uintptr_t)id,0};
    FN(void(*)(void*,const uint16_t*,const uint16_t*,const uint32_t*),0x10041648u)
        (0,title,body,cfg);
}
ARM int pnbc_cm24_enabled(uint32_t b,uint32_t command){
    if(command!=CUT&&command!=COPY&&command!=PASTE)return pnbc_original_enabled(b,command);
    if(!common(b,command))return 0;
    char path[256];
    if(command==PASTE){if(!clipboard_valid())return pnbc_original_enabled(b,command);return !destination(b,path);}
    return !selection(b,path);
}
__attribute__((noreturn)) static void stop(int rc){pnbc_native_cm24.result=rc;for(;;)FN(void(*)(void),0x10338ee4u)();}
static void begin_lease(void){
    if(pnbc_native_cm24.active||pnbc_native_cm24.cursor_open)stop(PNBC_IO);
    zero(&lease,sizeof lease);zero(&logger,sizeof logger);
    int rc=pnlog_cm24_pause(&logger);if(rc)stop(rc);
    rc=pnns_cm24_acquire(&lease);if(rc)stop(rc);
    pnbc_native_cm24.active=1;pnbc_native_cm24.polls=0;pnbc_native_cm24.uncertain=0;
}
static void end_lease(int rc){
    if(close_cursor())rc=PNBC_IO;
    if(held()||pnbc_native_cm24.uncertain||(rc&&work.published))stop(PNBC_IO);
    int release=pnns_cm24_release(&lease);if(release)stop(release);
    pnbc_native_cm24.active=0;release=pnlog_cm24_resume(&logger);if(release)stop(release);
}
ARM void pnbc_cm24_command(uint32_t b,uint32_t command){
    if(command!=CUT&&command!=COPY&&command!=PASTE){pnbc_original_command(b,command);return;}
    if(command==PASTE&&!clipboard_valid()){pnbc_original_command(b,command);return;}
    if(!common(b,command))return;
    char path[256];int rc;work.published=0;++pnbc_native_cm24.attempts;
    if(command!=PASTE){
        rc=selection(b,path);
        if(!rc){begin_lease();rc=pnbc_select(&selected,&api,path,command==CUT?PNBC_CUT:PNBC_COPY);end_lease(rc);}
        if(!rc)rc=clipboard_set();
    }else{
        rc=destination(b,path);if(rc){status(rc);return;}
        begin_lease();
        rc=pnbc_paste(&selected,&work,&api,path);
        end_lease(rc);
        if(!selected.mode)FN(int32_t(*)(void),0x105ee2f8u)();
        if(!rc&&browser()==b)FN(void(*)(uint32_t),0x1030feb0u)(b);
    }
    pnbc_native_cm24.result=rc;status(rc);
}

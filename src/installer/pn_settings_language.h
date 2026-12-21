/* SPDX-License-Identifier: MIT
 * Ordinary CM 3.1 settings reader, used only in the short-lived disk tools.
 * The public file API opens the existing settings ZIP read-only. Older SDK
 * releases have no direct locale query. No memory or file survives the dialog.
 * Only the bounded settings.xml member is read, never extracted to disk.
 */
#ifndef PN_SETTINGS_LANGUAGE_H
#define PN_SETTINGS_LANGUAGE_H
#include <stdint.h>

struct pm_bits {
    const uint8_t *data;
    unsigned pos, end, bad;
};
struct pm_codes {
    uint16_t count[16], symbol[288];
};
struct pm_settings {
    uint8_t data[1536], xml[2048], lens[320];
    struct pm_codes lit, dist;
};
static uint32_t pm_take(struct pm_bits *b,unsigned bits) {
    if(bits>b->end-b->pos){b->bad=1;return 0;}
    uint32_t v=0;
    for(unsigned i=0;i<bits;i++,b->pos++)
        v|=((b->data[b->pos/8]>>(b->pos%8))&1u)<<i;
    return v;
}
static int pm_codes_init(struct pm_codes *h,const uint8_t *len,unsigned n) {
    unsigned at=0,slots=1;
    if(n>288)return 0;
    for(unsigned depth=1;depth<=15;depth++){
        unsigned start=at;
        for(unsigned i=0;i<n;i++)if(len[i]==depth)h->symbol[at++]=(uint16_t)i;
        h->count[depth]=(uint16_t)(at-start);
        slots*=2;
        if(slots<h->count[depth])return 0;
        slots-=h->count[depth];
    }
    return 1;
}
static unsigned pm_symbol(struct pm_bits *b,const struct pm_codes *h) {
    unsigned at=0,code=0;
    for(unsigned depth=1;depth<=15;depth++){
        code=2*code+pm_take(b,1);
        if(code<h->count[depth])return h->symbol[at+code];
        at+=h->count[depth];
        code-=h->count[depth];
    }
    b->bad=1;
    return 0;
}
static int pm_tables(struct pm_bits *b,struct pm_settings *w,unsigned kind) {
    unsigned lit=288,dist=32;
    if(kind==1){
        for(unsigned i=0;i<288;i++)w->lens[i]=i<144?8:i<256?9:i<280?7:8;
        for(unsigned i=288;i<320;i++)w->lens[i]=5;
    }else if(kind==2){
        static const uint8_t order[]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
        uint8_t lengths[19]={0};
        lit=257+pm_take(b,5);
        dist=1+pm_take(b,5);
        unsigned codes=4+pm_take(b,4);
        if(lit>286)return 0;
        for(unsigned i=0;i<codes;i++)lengths[order[i]]=(uint8_t)pm_take(b,3);
        if(b->bad||!pm_codes_init(&w->lit,lengths,19))return 0;
        unsigned n=0;
        while(n<lit+dist){
            unsigned code=pm_symbol(b,&w->lit),count=1;
            if(code==16){
                if(!n)return 0;
                count=3+pm_take(b,2);code=w->lens[n-1];
            }else if(code==17||code==18){
                count=code==17?3+pm_take(b,3):11+pm_take(b,7);code=0;
            }
            if(b->bad||count>lit+dist-n)return 0;
            while(count--)w->lens[n++]=(uint8_t)code;
        }
    }else return 0;
    return w->lens[256] && pm_codes_init(&w->lit,w->lens,lit)
           && pm_codes_init(&w->dist,w->lens+lit,dist);
}
static int pm_inflate(struct pm_settings *w,const uint8_t *data,unsigned bytes,unsigned size) {
    struct pm_bits b={data,0,8*bytes,0};
    unsigned out=0,last=0;
    /* Tiny settings files normally use a single dynamic block. */
    for(unsigned block=0;!last&&block<16;block++){
        last=pm_take(&b,1);
        unsigned kind=pm_take(&b,2);
        if(!kind){
            b.pos=(b.pos+7)&~7u;
            unsigned count=pm_take(&b,16);
            if(pm_take(&b,16)!=(count^65535u)||b.bad||count>size-out)return 0;
            while(count--)w->xml[out++]=(uint8_t)pm_take(&b,8);
            if(b.bad)return 0;
            continue;
        }
        if(!pm_tables(&b,w,kind))return 0;
        for(;;){
            unsigned code=pm_symbol(&b,&w->lit);
            if(b.bad||code>285)return 0;
            if(code==256)break;
            if(out>=size)return 0;
            if(code<256){w->xml[out++]=(uint8_t)code;continue;}
            unsigned len;
            if(code<=264)len=code-254;
            else if(code==285)len=258;
            else{
                unsigned extra=1+(code-265)/4;
                len=3+((4+(code-265)%4)<<extra)+pm_take(&b,extra);
            }
            unsigned d=pm_symbol(&b,&w->dist),back;
            if(d>=30)return 0;
            if(d<=3)back=1+d;
            else{
                unsigned extra=d/2-1;
                back=1+((2+d%2)<<extra)+pm_take(&b,extra);
            }
            if(b.bad||back>out||len>size-out)return 0;
            while(len--){w->xml[out]=w->xml[out-back];out++;}
        }
    }
    return last&&out==size&&((b.pos+7)>>3)==bytes;
}
static unsigned pm_word(const uint8_t *p){
    return p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24);
}
static int pm_equal(const uint8_t *p,const char *s,unsigned len){
    for(unsigned i=0;i<len;i++)if(p[i]!=(uint8_t)s[i])return 0;
    return 1;
}
enum pm_language {PM_EN,PM_ZH_CN,PM_ZH_TW,PM_DA,PM_DE,PM_ES,PM_FI,PM_FR,PM_IT,PM_NL,PM_NO,PM_PT,PM_SV,PM_COUNT};
static unsigned pm_language_xml(const uint8_t *p,unsigned n){
    static const char tags[PM_COUNT][6]={"en","zh_CN","zh_TW","da","de","es","fi","fr","it","nl","no","pt","sv"};
    unsigned found=0,id=PM_EN;
    if(n<21||!pm_equal(p,"<settings>",10))return PM_EN;
    for(unsigned i=10;i+15<=n;i++){
        if(!pm_equal(p+i,"<lang>",6))continue;
        if(found++)return PM_EN;
        const uint8_t *s=p+i+6;
        unsigned len=pm_equal(s+2,"</lang>",7)?2:5;
        if(i+13+len>n||!pm_equal(s+len,"</lang>",7))return PM_EN;
        if(len==5&&pm_equal(s,"nl_BE",5))id=PM_NL;
        else for(unsigned j=0;j<PM_COUNT;j++)
            if(!tags[j][len]&&pm_equal(s,tags[j],len)){id=j;break;}
    }
    return id;
}
static unsigned pm_parse(struct pm_settings *w,unsigned n){
    uint8_t *p=w->data;
    if(n>sizeof(w->data)||n<42||pm_word(p)!=0x04034b50u||p[6]||p[7]||p[9]||
       pm_word(p+26)!=12||!pm_equal(p+30,"settings.xml",12))return PM_EN;
    unsigned packed=pm_word(p+18),size=pm_word(p+22);
    if(!packed||packed>n-42||!size||size>sizeof(w->xml))return PM_EN;
    if(p[8]==8){
        if(!pm_inflate(w,p+42,packed,size))return PM_EN;
    }else if(!p[8]&&packed==size){
        for(unsigned i=0;i<size;i++)w->xml[i]=p[42+i];
    }else return PM_EN;
    unsigned crc=0xffffffffu;
    for(unsigned i=0;i<size;i++){
        crc^=w->xml[i];
        for(unsigned j=0;j<8;j++)crc=(crc>>1)^((crc&1u)?0xedb88320u:0);
    }
    if(~crc!=pm_word(p+14))return PM_EN;
    return pm_language_xml(w->xml,size);
}
#ifndef PN_SETTINGS_TEST
static unsigned pm_current_language(void){
    struct pm_settings *w=pn_malloc(sizeof(*w));
    unsigned id=PM_EN;
    if(!w)return id;
    PN_FILE *file=pn_fopen("/phoenix/syst/settings/current.zip","rb");
    if(file){
        unsigned n=pn_fread(w->data,1,sizeof(w->data),file);
        int error=pn_ferror(file);
        if(!pn_fclose(file)&&!error)id=pm_parse(w,n);
    }
    pn_free(w);
    return id;
}
#endif
#endif

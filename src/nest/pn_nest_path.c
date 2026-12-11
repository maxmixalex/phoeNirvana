/* SPDX-License-Identifier: MIT
 * Shared strict path admission, independent of the durable transfer engine. */
#include "pn_nest.h"
static uint32_t length(const char *s) {
    if(!s)return PNNEST_PATH_BYTES;
    for(uint32_t n=0;n<PNNEST_PATH_BYTES;n++)if(!s[n])return n;
    return PNNEST_PATH_BYTES;
}
static uint8_t lower(uint8_t c) { return c>='A'&&c<='Z'?(uint8_t)(c+32):c; }
static int prefix(const char *s,uint32_t n,const char *p) {
    uint32_t i=0;while(p[i]){if(i==n||lower((uint8_t)s[i])!=(uint8_t)p[i])return 0;i++;}return 1;
}
static int suffix(const char *s,uint32_t n,const char *p) {
    uint32_t m=0;while(p[m])m++;
    return n>=m&&prefix(s+n-m,m,p);
}
static int component(const char *s,uint32_t n) {
    if(!n||n>128||s[0]=='.'||s[n-1]=='.'||s[n-1]==' ')return 0;
    /* Conservatively reserve internal/system names in every component.
     * Native case/normalization aliases must additionally be rejected by I/O. */
    if(prefix(s,n,"phoe")||prefix(s,n,"pncz")||prefix(s,n,"system")||
       prefix(s,n,"launcher")||prefix(s,n,"transaction")||prefix(s,n,"backup")||
       (n==4&&prefix(s,n,"nest"))||suffix(s,n,".pnsc")||suffix(s,n,".pncz")||
       suffix(s,n,".tcc2")||suffix(s,n,".bak")||suffix(s,n,".tmp")||
       suffix(s,n,".pn34tmp.tns")||suffix(s,n,".pn34bak.tns"))return 0;
    for(uint32_t i=0;i<n;) {
        uint32_t c=(uint8_t)s[i++],need=0,min=0;
        if(c<128) {
            if(c<32||c==127||c=='\\'||c==':'||c=='/'||c=='*'||c=='?'||c=='"'||c=='<'||c=='>'||c=='|')return 0;
            continue;
        }
        if(c>=0xc2&&c<=0xdf){need=1;min=0x80;c&=0x1f;}
        else if(c>=0xe0&&c<=0xef){need=2;min=0x800;c&=15;}
        else if(c>=0xf0&&c<=0xf4){need=3;min=0x10000;c&=7;}
        else return 0;
        if(need>n-i)return 0;
        while(need--){uint32_t x=(uint8_t)s[i++];if((x&0xc0)!=0x80)return 0;c=(c<<6)|(x&63);}
        if(c<min||c>0x10ffff||(c>=0xd800&&c<=0xdfff)||
           (c>=0x80&&c<=0x9f)||(c>=0xfdd0&&c<=0xfdef)||(c&0xffff)>=0xfffe||
           c==0x2028||c==0x2029||(c>=0x202a&&c<=0x202e)||
           (c>=0x2066&&c<=0x2069)||c==0xfeff)return 0;
    }
    return 1;
}
int pnnest_path_valid(const char *s) {
    uint32_t n=length(s),begin=0,depth=0;
    if(!n||n==PNNEST_PATH_BYTES)return 0;
    for(uint32_t i=0;i<=n;i++)if(i==n||s[i]=='/') {
        if(++depth>8||!component(s+begin,i-begin))return 0;
        begin=i+1;
    }
    return 1;
}

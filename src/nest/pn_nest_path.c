/* SPDX-License-Identifier: MIT
 * Shared strict path admission, independent of the durable transfer engine. */
#include "pn_nest.h"
#include "pn_nest_utf8.h"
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
static int os_update(const char *s,uint32_t n) {
    static const char extensions[][6]={
        ".tco2",".tcc2",".tct2",".tco",".tcc",".tmo",".tmc",".tno",".tnc"
    };
    /* Transfer tools can append .tns repeatedly. Match only a complete
     * extension, so names like notes.tco2.example.tns still work. */
    while(suffix(s,n,".tns"))n-=4;
    for(uint32_t i=0;i<sizeof(extensions)/sizeof(*extensions);i++)
        if(suffix(s,n,extensions[i]))return 1;
    return 0;
}
static int component(const char *s,uint32_t n) {
    if(!n||n>128||s[0]=='.'||s[n-1]=='.'||s[n-1]==' ')return 0;
    /* Conservatively reserve internal/system names in every component.
     * Native case/normalization aliases must additionally be rejected by I/O. */
    if(prefix(s,n,"phoe")||prefix(s,n,"pncz")||prefix(s,n,"system")||
       prefix(s,n,"launcher")||prefix(s,n,"transaction")||prefix(s,n,"backup")||
       (n==4&&prefix(s,n,"nest"))||suffix(s,n,".pnsc")||suffix(s,n,".pncz")||
       os_update(s,n)||suffix(s,n,".bak")||suffix(s,n,".tmp")||
       suffix(s,n,".pn34tmp.tns")||suffix(s,n,".pn34bak.tns"))return 0;
    return pnnest_utf8_component(s,n);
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

/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_UTF8_H
#define PHOE_NEST_UTF8_H
#include <stdint.h>
/* Shared component encoding/character admission. Root ownership and protected
 * relative names are checked separately by their actual callers. */
static inline __attribute__((always_inline)) int pnnest_utf8_component(const char *s,uint32_t n) {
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
#endif

/* Offline model installation fixture only. Source file bytes are immutable
 * preloaded input, split across explicit free diagnostic RAM. ARM decodes one
 * bounded block, verifies its CRC, and writes through original REL. No host
 * file implementation, sector RPC, NAND layout or fixed extent is supplied.
 */
#include <stdint.h>
#define REPORT ((volatile uint32_t *)0x110e0a00u)
#define TABLE ((uint32_t *)0x110e1000u)
#define BUFFER ((uint8_t *)0x110e2000u)
#define PART (4u*1024u*1024u)
static uint8_t byte_at(uint32_t off) {
    return off<PART?*(const uint8_t *)(0x10c00000u+off):*(const uint8_t *)(0x11100000u+off-PART);
}
static uint32_t word_at(uint32_t off) {
    return byte_at(off)|((uint32_t)byte_at(off+1)<<8)|((uint32_t)byte_at(off+2)<<16)|((uint32_t)byte_at(off+3)<<24);
}
static uint32_t crc_update(uint32_t crc,const uint8_t *p,uint32_t n) {
    while(n--)crc=(crc>>8)^TABLE[(crc^*p++)&255u];return crc;
}
static int32_t fail(uint32_t stage,int32_t code) {
    REPORT[1]=3;REPORT[2]=stage;REPORT[6]=(uint32_t)code;return -1;
}
__attribute__((noinline)) void pnr_install_checkpoint(uint32_t bytes) {REPORT[3]=bytes;}
static int decode(uint32_t *cursor,uint32_t stored,uint32_t plain) {
    uint32_t off=*cursor,raw=stored>>31,n=stored&0x7fffffffu;
    if(!n || n>PNR_INPUT_BYTES-off || !plain || plain>8192)return 0;
    uint32_t end=off+n,out=0;
    if(raw) {
        if(n!=plain)return 0;
        while(off<end)BUFFER[out++]=byte_at(off++);
    } else {
        while(off<end) {
            uint32_t token=byte_at(off++),literal=token>>4;
            if(literal==15) {
                uint32_t more;do{if(off==end)return 0;more=byte_at(off++);literal+=more;if(literal>8192)return 0;}while(more==255);
            }
            if(literal>end-off || literal>plain-out)return 0;
            while(literal--)BUFFER[out++]=byte_at(off++);
            if(off==end)break;
            if(end-off<2)return 0;
            uint32_t distance=byte_at(off)|((uint32_t)byte_at(off+1)<<8);off+=2;
            if(!distance || distance>out)return 0;
            uint32_t length=(token&15)+4;
            if((token&15)==15) {
                uint32_t more;do{if(off==end)return 0;more=byte_at(off++);length+=more;if(length>8192)return 0;}while(more==255);
            }
            if(length>plain-out)return 0;
            while(length--){BUFFER[out]=BUFFER[out-distance];out++;}
        }
    }
    *cursor=off;return off==end && out==plain;
}
int32_t pnr_install_run(void) {
    for(uint32_t i=0;i<16;i++)REPORT[i]=0;
    REPORT[0]=0x33494e50;REPORT[1]=1;
    for(uint32_t i=0;i<256;i++) {
        uint32_t x=i;for(uint32_t j=0;j<8;j++)x=(x>>1)^(0xedb88320u&-(x&1u));TABLE[i]=x;
    }
    if(word_at(0)!=0x33424c50u || word_at(4)!=1 || word_at(16)!=8192 || word_at(20)!=PNR_INPUT_BYTES)return fail(1,-1);
    uint32_t total=word_at(8),blocks=word_at(12),expected_crc=word_at(24);
    if(total!=PNR_FILE_BYTES || blocks!=(total+8191)/8192 || blocks>8192)return fail(2,-1);
    if(((int32_t(*)(void))PNR_RESET)())return fail(3,-1);
    if(((int32_t(*)(uint32_t))PNR_PHYSICAL_SETUP)(59008))return fail(4,-1);
    if(((int32_t(*)(void))0x1036d870u)())return fail(5,-1);
    if(((int32_t(*)(void))0x10394e78u)())return fail(6,-1);
    if(((int32_t(*)(uint32_t,uint32_t))0x10394f60u)(0,0))return fail(7,-1);
    int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,"A:\\phoe-os.pnsc",0x102,0x100);
    if(fd<0)return fail(8,fd);
    uint32_t cursor=32,written=0,crc=UINT32_MAX;REPORT[2]=9;
    for(uint32_t i=0;i<blocks;i++) {
        if(cursor>PNR_INPUT_BYTES-12)return fail(10,-1);
        uint32_t stored=word_at(cursor),plain=word_at(cursor+4),expected=word_at(cursor+8);cursor+=12;
        if(plain>total-written || !decode(&cursor,stored,plain))return fail(11,(int32_t)i);
        if((crc_update(UINT32_MAX,BUFFER,plain)^UINT32_MAX)!=expected)return fail(12,(int32_t)i);
        crc=crc_update(crc,BUFFER,plain);
        int32_t rc=((int32_t(*)(int32_t,const void*,uint32_t))0x10395998u)(fd,BUFFER,plain);
        if(rc!=(int32_t)plain)return fail(13,rc);
        written+=plain;REPORT[4]=i+1;REPORT[3]=written;
        if(!(written&0xfffffu) || written==total)pnr_install_checkpoint(written);
    }
    if(cursor!=PNR_INPUT_BYTES || written!=total || (crc^UINT32_MAX)!=expected_crc)return fail(14,-1);
    REPORT[5]=crc^UINT32_MAX;
    int32_t rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,2);
    if(rc!=(int32_t)total)return fail(15,rc);
    rc=((int32_t(*)(int32_t))0x10396164u)(fd);if(rc)return fail(16,rc);
    rc=((int32_t(*)(uint32_t))0x10395004u)(0);if(rc)return fail(17,rc);
    rc=((int32_t(*)(void*))PNR_PHYSICAL_SYNC)(0);if(rc)return fail(18,rc);
    REPORT[2]=19;REPORT[1]=2;return 0;
}

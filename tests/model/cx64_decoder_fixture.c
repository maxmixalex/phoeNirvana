#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "pn_cx64_decode.h"
static void check(int condition,const char *message)
{ if(!condition){fprintf(stderr,"%s\n",message);exit(1);} }
static uint32_t word(const unsigned char *p)
{ return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
static void put(unsigned char *p,uint32_t x)
{ for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(x>>(8*i)); }
static void crc(unsigned char *p)
{ put(p+104,0);put(p+104,pncp_crc32(p,128)); }
static int fill(const unsigned char *p,size_t n,unsigned char c)
{ for(size_t i=0;i<n;i++)if(p[i]!=c)return 0;return 1; }
int main(int argc,char **argv)
{
    check(argc==3,"payload and expected raw arguments");
    size_t input_size=PNCP_INPUT_END-PNCP_INPUT_BASE,output_size=PNCP_OUTPUT_END-PNCP_OUTPUT_BASE;
    unsigned char *in=mmap((void*)PNCP_INPUT_BASE,input_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    unsigned char *out=mmap((void*)PNCP_OUTPUT_BASE,output_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    check(in==(void*)PNCP_INPUT_BASE&&out==(void*)PNCP_OUTPUT_BASE,"dedicated host fixture mappings");
    FILE *file=fopen(argv[1],"rb");check(file!=NULL,"payload open");size_t n=fread(in,1,input_size,file);check(!ferror(file)&&feof(file),"payload bounded read");fclose(file);
    check(n>=146&&n<input_size,"payload extent");uint32_t raw=word(in+16);check(raw>24u*1024u*1024u&&raw<output_size,"exercise actual new output range");
    memset(out,0xa5,output_size);
    check(pncp_decode(in-4,(uint32_t)n,out,(uint32_t)output_size)==PNCP_ARGUMENT,"low input rejected before read");
    check(fill(out,output_size,0xa5),"low input wrote output");
    unsigned char header[128];memcpy(header,in,128);put(in+108,2);put(in+112,0x12000000);put(in+120,0x02000000);crc(in);
    check(pncp_decode(in,(uint32_t)n,out,(uint32_t)output_size)==PNCP_BOUNDS,"CM model rejected by explicit CX decoder");
    check(fill(out,output_size,0xa5),"foreign model wrote output");memcpy(in,header,128);
    check(pncp_decode(in,(uint32_t)n,out,raw-1)==PNCP_BOUNDS,"short output capacity rejected");
    check(fill(out,output_size,0xa5),"short capacity wrote output");
    in[n-1]^=1;check(pncp_decode(in,(uint32_t)n,out,(uint32_t)output_size)==PNCP_INPUT_HASH,"corrupt compressed input rejected");
    check(fill(out,output_size,0xa5),"bad packed hash wrote output");in[n-1]^=1;
    check(pncp_decode(in,(uint32_t)n,out,(uint32_t)output_size)==PNCP_OK,"actual large CX runtime decode");
    check(fill(out+raw,output_size-raw,0xa5),"decoder wrote past bound output");
    file=fopen(argv[2],"rb");check(file!=NULL,"raw open");unsigned char buffer[4096];size_t pos=0,k;
    while((k=fread(buffer,1,sizeof(buffer),file))){check(pos+k<=raw&&!memcmp(out+pos,buffer,k),"decoded bytes differ from exact raw");pos+=k;}
    check(pos==raw&&!ferror(file)&&feof(file),"raw exact extent");fclose(file);
    in[40]^=1;crc(in);check(pncp_decode(in,(uint32_t)n,out,(uint32_t)output_size)==PNCP_OUTPUT_HASH,"raw integrity mismatch not rejected");
    check(fill(out,raw,0)&&fill(out+raw,output_size-raw,0xa5),"failed decoded output erase extent");
    printf("{\"passed\":6,\"raw_bytes\":%u,\"packed_file_bytes\":%zu,\"exact_raw_bytes_equal\":true,\"native_host_C_only\":true,\"guest_boot\":false}\n",raw,n);
    return 0;
}

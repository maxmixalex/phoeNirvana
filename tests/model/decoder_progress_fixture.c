/* Actual original/chunked decoder with declared host-only progress callbacks. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "pn_compressed.h"
#include "pn_stage_record.h"
extern int baseline_pncp_decode(const void *,uint32_t,void *,uint32_t);
static uint32_t current,previous,total_previous,calls,lzma_calls,invalid;
void pnda_progress(uint32_t stage,uint32_t done,uint32_t total) {
    if(stage!=current){current=stage;previous=0;total_previous=total;}
    if(total!=total_previous || done>total || done<previous)invalid++;
    previous=done;calls++;if(stage==PN_STAGE_LZMA)lzma_calls++;
}
void pnda_hash_progress(uint32_t done,uint32_t total) {
    if(current)pnda_progress(current,done,total);
}
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    FILE *f=fopen(argv[1],"rb");if(!f)return 3;
    if(fseek(f,0,SEEK_END))return 4;
    long n=ftell(f);if(n<128 || n>=7*1024*1024 || fseek(f,0,SEEK_SET))return 5;
    void *input=mmap((void *)PNCP_INPUT_BASE,7*1024*1024,PROT_READ|PROT_WRITE,
                     MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    void *output=mmap((void *)PNCP_OUTPUT_BASE,24*1024*1024,PROT_READ|PROT_WRITE,
                      MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    if(input!=(void *)PNCP_INPUT_BASE || output!=(void *)PNCP_OUTPUT_BASE)return 6;
    if(fread(input,1,(size_t)n,f)!=(size_t)n || fclose(f))return 7;
    uint32_t raw=((uint32_t *)input)[4];if(!raw || raw>=24*1024*1024)return 8;
    memset(output,0x5c,24*1024*1024);
    int baseline=baseline_pncp_decode(input,(uint32_t)n,output,24*1024*1024);
    void *reference=malloc(24*1024*1024);if(!reference)return 9;
    memcpy(reference,output,24*1024*1024);
    memset(output,0x5c,24*1024*1024);current=previous=total_previous=calls=lzma_calls=invalid=0;
    int animated=pncp_decode(input,(uint32_t)n,output,24*1024*1024);
    if(baseline!=atoi(argv[2]) || animated!=baseline || invalid ||
       memcmp(reference,output,24*1024*1024))return 10;
    if(!animated && (lzma_calls<3 || previous!=raw))return 11;
    printf("{\"baseline\":%d,\"animated\":%d,\"full_24MiB_equal\":true,\"callbacks\":%u,\"lzma_callbacks\":%u,\"invalid_progress\":%u}\n",
            baseline,animated,calls,lzma_calls,invalid);
    free(reference);munmap(input,7*1024*1024);munmap(output,24*1024*1024);return 0;
}

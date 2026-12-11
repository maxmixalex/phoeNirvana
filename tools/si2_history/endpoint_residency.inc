#include <sys/mman.h>
#include <fcntl.h>
// Returns:0 skipped dirty/disabled;1 reclaimed;2 skipped unmarked private change;-1 error.
static int pn_endpoint_reclaim(void *mapping,size_t bs,uint32_t block,int fd,bool dirty,bool readonly){
 if((dirty&&!getenv("PN_HISTORY_RECLAIM_IDENTICAL_DIRTY"))||!readonly)return 0;
 long hp=sysconf(_SC_PAGESIZE);unsigned char backing[135168];
 void *start=(unsigned char*)mapping+uint64_t(block)*bs;
 if(bs!=sizeof backing||hp<=0||bs%hp||uintptr_t(start)%hp||fd<0||(fcntl(fd,F_GETFL)&O_ACCMODE)!=O_RDONLY)return -1;
 size_t have=0;
 while(have<bs){ssize_t n=pread(fd,backing+have,bs-have,uint64_t(block)*bs+have);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;have+=n;}
 if(memcmp(start,backing,bs))return 2;
 return madvise(start,bs,MADV_DONTNEED)==0?1:-1;
}

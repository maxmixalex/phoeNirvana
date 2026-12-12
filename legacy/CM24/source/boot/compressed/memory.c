#include <stddef.h>
#include <stdint.h>
void *memcpy(void *d,const void *s,size_t n) {
  unsigned char *p=d;const unsigned char *q=s;while(n--)*p++=*q++;return d;
}
void *memmove(void *d,const void *s,size_t n) {
  unsigned char *p=d;const unsigned char *q=s;
  /* ARM926 permits only aligned word transfers here. Different alignment
   * stays on the byte path; equal alignment copies the bounded prefix/tail
   * before whole words. may_alias retains byte-storage aliasing semantics. */
  typedef uint32_t word __attribute__((__may_alias__));
  if((uintptr_t)p<(uintptr_t)q){
    if(!(((uintptr_t)p^(uintptr_t)q)&3u)){
      while(n && ((uintptr_t)p&3u)){*p++=*q++;--n;}
      while(n>=4u){*(word *)p=*(const word *)q;p+=4;q+=4;n-=4u;}
    }
    while(n--)*p++=*q++;
  }else{
    p+=n;q+=n;
    if(!(((uintptr_t)p^(uintptr_t)q)&3u)){
      while(n && ((uintptr_t)p&3u)){*--p=*--q;--n;}
      while(n>=4u){p-=4;q-=4;*(word *)p=*(const word *)q;n-=4u;}
    }
    while(n--)*--p=*--q;
  }
  return d;
}
void *memset(void *d,int c,size_t n) {
  unsigned char *p=d;while(n--)*p++=(unsigned char)c;return d;
}

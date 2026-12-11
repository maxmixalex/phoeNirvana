#include <stddef.h>
#include <stdint.h>
void *memcpy(void *d,const void *s,size_t n) {
  unsigned char *p=d;const unsigned char *q=s;while(n--)*p++=*q++;return d;
}
void *memmove(void *d,const void *s,size_t n) {
  unsigned char *p=d;const unsigned char *q=s;
  if((uintptr_t)p<(uintptr_t)q){while(n--)*p++=*q++;}else{p+=n;q+=n;while(n--)*--p=*--q;}return d;
}
void *memset(void *d,int c,size_t n) {
  unsigned char *p=d;while(n--)*p++=(unsigned char)c;return d;
}

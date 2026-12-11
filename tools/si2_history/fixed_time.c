#include <time.h>
/* Host test-only clock control; no guest NAND/CPU hooks. */
time_t time(time_t *p) { time_t t = (time_t)1796565600; if(p) *p=t; return t; }

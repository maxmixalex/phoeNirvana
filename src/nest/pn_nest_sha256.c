/* SPDX-License-Identifier: MIT — one bounded implementation in native Nest. */
#define PN_NEST_SHA256_IMPLEMENTATION
#include "pn_nest_sha256.h"
void pnnest_sha256_start(struct sha*s){start(s);}
void pnnest_sha256_update(struct sha*s,const uint8_t*p,uint32_t n){update(s,p,n);}
void pnnest_sha256_finish(struct sha*s,uint8_t*p){finish(s,p);}

/* SPDX-License-Identifier: MIT */
#ifndef PHOE_BROWSER_COPY_H
#define PHOE_BROWSER_COPY_H
#include <stdint.h>

#define PNBC_PATH 256u
#define PNBC_CHUNK 1024u
#define PNBC_DEPTH 16u
#define PNBC_ENTRIES 4096u
enum pnbc_result { PNBC_OK=0, PNBC_ABSENT=1, PNBC_INVALID=-5801,
    PNBC_CONFLICT=-5802, PNBC_CHANGED=-5803, PNBC_SPACE=-5804,
    PNBC_POWER=-5805, PNBC_IO=-5806, PNBC_BUSY=-5807, PNBC_LIMIT=-5808 };
enum { PNBC_FILE=1, PNBC_DIRECTORY=2, PNBC_COPY=1, PNBC_CUT=2 };
struct pnbc_stat { uint32_t kind,dev,ino,mode,bytes,mtime,ctime; };
struct pnbc_api {
    int (*stat)(const char *,struct pnbc_stat *);
    int (*next)(const char *,uint32_t,char [PNBC_PATH],struct pnbc_stat *);
    int32_t (*open)(const char *,uint32_t);
    int32_t (*read)(int32_t,void *,uint32_t);
    int32_t (*write)(int32_t,const void *,uint32_t);
    int (*close)(int32_t);
    int (*mkdir)(const char *);
    int (*rename)(const char *,const char *);
    int (*sync)(void);
    int (*poll)(void);
    int (*space)(uint32_t,uint32_t,uint32_t);
    /* These are only called for this invocation's exclusively created,
     * unpublished stage, before the caller releases its original lease. */
    int (*cleanup_ready)(void);
    int (*remove)(const char *,uint32_t);
};
struct pnbc_selection {
    uint32_t mode,generation;
    struct pnbc_stat identity;
    char source[PNBC_PATH];
};
struct pnbc_work {
    /* active=2 records exclusive stage creation in the current call. It is
     * cleared on return and must never be reconstructed from a file name. */
    uint32_t serial,active,published,files,directories,bytes,copied;
    int result;
    char target[PNBC_PATH],stage[PNBC_PATH],path[PNBC_PATH],other[PNBC_PATH],leaf[PNBC_PATH];
    uint32_t next_index[PNBC_DEPTH],path_length[PNBC_DEPTH];
    uint8_t buffer[PNBC_CHUNK];
};
int pnbc_path(const char *,int);
int pnbc_select(struct pnbc_selection *,const struct pnbc_api *,const char *,uint32_t);
/* Caller holds actual exclusive native namespace ownership throughout this
 * call. Copy uses a private same-parent staging root and never removes source;
 * Cut is the original no-replace same-volume rename, never copy+delete. */
int pnbc_paste(struct pnbc_selection *,struct pnbc_work *,const struct pnbc_api *,const char *);
#endif

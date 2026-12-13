/* SPDX-License-Identifier: MIT */
#include "pn_launcher_preflight.h"
#include "pnsc_transaction.h"

static uint32_t read32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void clear(void *p,uint32_t n) {
    uint8_t *b=p; while(n--) *b++=0;
}
static int distinct(const void *a,uint32_t an,const void *b,uint32_t bn) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&
           (x+an<=y||y+bn<=x);
}
int32_t pnl_check_existing(const struct pnl_read_io *io,void *owner,
    void *scratch,uint32_t scratch_bytes,const uint8_t identity[32],
    struct pnl_observation *observation) {
    uint8_t *buffer=scratch;void *file;uint32_t remaining,got;
    int32_t result=PNL_ARGUMENT;struct pnst_identity parsed;
    if(!io||!io->open||!io->read||!io->error||!io->close||!identity||!observation||
       scratch_bytes<PNL_SCRATCH_BYTES||
       !distinct(scratch,PNL_SCRATCH_BYTES,identity,32)||
       !distinct(scratch,PNL_SCRATCH_BYTES,observation,sizeof(*observation))||
       !distinct(scratch,PNL_SCRATCH_BYTES,io,sizeof(*io))||
       !distinct(observation,sizeof(*observation),identity,32)||
       !distinct(observation,sizeof(*observation),io,sizeof(*io))) return result;
    clear(observation,sizeof(*observation));
    if(read32(identity+16)!=PNL_CONTAINER_SECTORS||
       read32(identity+20)!=PNL_CONTAINER_BYTES||read32(identity+24)!=1||read32(identity+28))
        goto finished;
    file=io->open(owner,"/phoe-os.pnsc");
    if(!file) {result=PNL_OPEN;goto finished;}
    observation->opened=1;
    got=io->read(owner,file,buffer,PNST_SECTOR_BYTES);
    observation->read_calls++;
    if(got>PNST_SECTOR_BYTES) {result=PNL_READ;goto close;}
    observation->bytes_read+=got;
    if(got!=PNST_SECTOR_BYTES||io->error(owner,file)) {result=PNL_READ;goto close;}
    if(pnst_validate_header(buffer,PNST_SECTOR_BYTES,PNL_CONTAINER_BYTES,
                            identity,PNL_CONTAINER_SECTORS,&parsed)) {
        result=PNL_HEADER;goto close;
    }
    observation->header_valid=1;
    /* Header validation is complete and parsed owns its result. Reuse the
     * whole already-owned scratch area for the sequential readability scan;
     * no header pointer is retained and no file byte or final check is skipped. */
    remaining=PNL_CONTAINER_BYTES-PNST_SECTOR_BYTES;
    while(remaining) {
        uint32_t n=remaining>PNL_SCRATCH_BYTES?PNL_SCRATCH_BYTES:remaining;
        got=io->read(owner,file,buffer,n);
        observation->read_calls++;
        if(got>n) {result=PNL_READ;goto close;}
        observation->bytes_read+=got;
        if(got!=n) {result=PNL_READ;goto close;}
        remaining-=n;
    }
    got=io->read(owner,file,buffer+PNST_SECTOR_BYTES,1);
    observation->read_calls++;
    if(got||io->error(owner,file)) {result=PNL_TRAILING;goto close;}
    observation->exact_length=1;result=PNL_OK;
close:
    observation->close_attempted=1;
    if(io->close(owner,file)) {if(result==PNL_OK)result=PNL_CLOSE;}
    else observation->close_succeeded=1;
finished:
    observation->result=result;return result;
}

#if defined(PN_LAUNCH_NATIVE)
typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *,const char *);
extern uint32_t pn_fread(void *,uint32_t,uint32_t,PN_FILE *);
extern int pn_ferror(PN_FILE *);
extern int pn_fclose(PN_FILE *);
static void *normal_open(void *owner,const char *path) {
    (void)owner;return pn_fopen(path,"rb");
}
static uint32_t normal_read(void *owner,void *file,void *data,uint32_t bytes) {
    (void)owner;return pn_fread(data,1,bytes,file);
}
static int32_t normal_error(void *owner,void *file) {(void)owner;return pn_ferror(file);}
static int32_t normal_close(void *owner,void *file) {(void)owner;return pn_fclose(file);}
int pn_launcher_preflight(const char *program,uint8_t *scratch,uint32_t bytes,
                          const uint8_t identity[32]) {
    struct pnl_read_io io;struct pnl_observation observation;int32_t result;
    (void)program;
    if(bytes!=PNL_CONTAINER_BYTES)return PNL_ARGUMENT;
    io.open=normal_open;io.read=normal_read;io.error=normal_error;io.close=normal_close;
    result=pnl_check_existing(&io,0,scratch,PNL_SCRATCH_BYTES,identity,&observation);
    if(result)return result;
    /* NO success token, weak fallback or compile-time bypass. These ordinary
     * callbacks own only their read handle, not every live stock filesystem
     * actor. A future real handoff needs a separately qualified native path. */
    return PNL_STOCK_HANDOFF_UNQUALIFIED;
}
#endif

const char *pn_launcher_error(int result) {
    switch(result) {
    case PNL_ARGUMENT:return "Container identity or validation memory is invalid.";
    case PNL_OPEN:return "Cannot open existing /phoe-os.pnsc. No container was created.";
    case PNL_READ:return "Existing container could not be completely read.";
    case PNL_HEADER:return "Container header, UUID, capacity or protocol does not match.";
    case PNL_TRAILING:return "Container length or final read status does not match.";
    case PNL_CLOSE:return "Container file close failed. No handoff attempted.";
    case PNL_STOCK_HANDOFF_UNQUALIFIED:
        return "Container checked. Original OS filesystem handoff is not qualified. Original OS preserved.";
    default:return "Container preflight failed. Original OS preserved.";
    }
}

/* SPDX-License-Identifier: MIT */
#include "pn_launcher_preflight.h"
#include "pnsc_transaction.h"
#include "../stock_container/pn_sparse.h"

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
    uint8_t *buffer=scratch;void *file;uint32_t got;
    int32_t result=PNL_ARGUMENT;struct pnst_identity parsed;
    if(!io||!io->open||!io->read||!io->error||!io->close||!identity||!observation||
       scratch_bytes<PNL_SCRATCH_BYTES||
       !distinct(scratch,scratch_bytes,identity,32)||
       !distinct(scratch,scratch_bytes,observation,sizeof(*observation))||
       !distinct(scratch,scratch_bytes,io,sizeof(*io))||
       !distinct(observation,sizeof(*observation),identity,32)||
       !distinct(observation,sizeof(*observation),io,sizeof(*io))) return result;
    clear(observation,sizeof(*observation));
    uint32_t sectors=read32(identity+16);
#ifdef PN_DISK_FAMILY
    if(!sectors||sectors>40960u||sectors%8192u)goto finished;
#else
    if(sectors!=PNL_CONTAINER_SECTORS)goto finished;
#endif
    uint32_t bytes=22528u+2048u*sectors;
    if(read32(identity+20)!=bytes||read32(identity+24)!=1||read32(identity+28))
        goto finished;
    file=io->open(owner,"/phoe-os.pnsc");
    if(!file) {result=PNL_OPEN;goto finished;}
    observation->opened=1;
    got=io->read(owner,file,buffer,PNST_SECTOR_BYTES);
    observation->read_calls++;
    if(got>PNST_SECTOR_BYTES) {result=PNL_READ;goto close;}
    observation->bytes_read+=got;
    if(got!=PNST_SECTOR_BYTES||io->error(owner,file)) {result=PNL_READ;goto close;}
#if defined(PN_UNIFIED) && defined(PN_DISK_FAMILY)
    int sparse=sp_header(buffer);
    if(sparse)sp_mark(buffer,0);
#endif
    if(pnst_validate_header(buffer,PNST_SECTOR_BYTES,bytes,
                            identity,sectors,&parsed)) {
        result=PNL_HEADER;goto close;
    }
    observation->header_valid=1;
#if defined(PN_UNIFIED) && defined(PN_DISK_FAMILY)
    if(sparse){
        extern unsigned pn_sparse_bytes(void*,unsigned);
        if(!pn_sparse_bytes(file,sectors)){result=PNL_READ;goto close;}
        observation->exact_length=1;result=PNL_OK;goto close;
    }
#endif
#if defined(PN_PAIRED_DECODE) && PNL_CONTAINER_SECTORS == 8192u
    /* Same open handle as the validated format-3 header. A read of the
     * last expected byte followed by EOF detects both short and long files.
     * Data and recovery records stay with the filesystem that owns them. */
    extern int pn_fseek(void *,long,int);
    if(pn_fseek(file,(long)(bytes-1u),0)) {result=PNL_READ;goto close;}
    got=io->read(owner,file,buffer,1);
    observation->read_calls++;
    if(got!=1u||io->error(owner,file)) {result=PNL_READ;goto close;}
    observation->bytes_read++;
#else
    /* Header validation is complete and parsed owns its result. Reuse the
     * whole already-owned scratch area for the sequential readability scan;
     * no header pointer is retained and no file byte or final check is skipped. */
    uint32_t remaining=bytes-PNST_SECTOR_BYTES;
    while(remaining) {
        uint32_t n=remaining>scratch_bytes?scratch_bytes:remaining;
        got=io->read(owner,file,buffer,n);
        observation->read_calls++;
        if(got>n) {result=PNL_READ;goto close;}
        observation->bytes_read+=got;
        if(got!=n) {result=PNL_READ;goto close;}
        remaining-=n;
    }
#endif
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
    case PNL_OPEN:return "Cannot open the selected disk. No container was created.";
    case PNL_READ:return "Cannot read the virtual disk. Its file may be incomplete.";
    case PNL_HEADER:return "Container header, UUID, capacity or protocol does not match.";
    case PNL_TRAILING:return "Container length or final read status does not match.";
    case PNL_CLOSE:return "Container file close failed. No handoff attempted.";
    case PNL_STOCK_HANDOFF_UNQUALIFIED:
        return "Container checked. Original OS filesystem handoff is not qualified. Original OS preserved.";
    default:return "Container preflight failed. Original OS preserved.";
    }
}

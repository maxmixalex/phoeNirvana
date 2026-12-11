/* SPDX-License-Identifier: MIT */
#include "pn_live_vfs.h"
#include "pn_launcher_preflight.h"
#ifdef PN_LAUNCH_ANIMATION
#include "pn_launcher_animation.h"
struct container_progress {struct pnla_state *animation;uint32_t read;};
#endif
extern void *pn_fopen(const char *,const char *);
extern uint32_t pn_fread(void *,uint32_t,uint32_t,void *);
extern int pn_ferror(void *);
extern int pn_fclose(void *);
extern int pn_control_irqs(int);
static void *open_existing(void *owner,const char *path) {(void)owner;return pn_fopen(path,"rb");}
static uint32_t read_existing(void *owner,void *f,void *data,uint32_t bytes) {
    uint32_t got=pn_fread(data,1,bytes,f);
#ifdef PN_LAUNCH_ANIMATION
    struct container_progress *p=owner;
    if (p && got<=bytes && got<=PNL_CONTAINER_BYTES-p->read) {
        uint32_t before=p->read;p->read+=got;
        if (p->read==PNL_CONTAINER_BYTES || (before>>16)!=(p->read>>16))
            pnla_progress(p->animation,PNLA_CONTAINER,p->read,PNL_CONTAINER_BYTES);
    }
#else
    (void)owner;
#endif
    return got;
}
static int32_t read_error(void *owner,void *f) {(void)owner;return pn_ferror(f);}
static int32_t close_existing(void *owner,void *f) {(void)owner;return pn_fclose(f);}
int pnl_validate_container(const char *program,uint8_t *scratch,uint32_t bytes,
                           const uint8_t identity[32]) {
#ifdef PN_LAUNCH_ANIMATION
    return pnl_validate_container_progress(program,scratch,bytes,identity,0);
}
int pnl_validate_container_progress(const char *program,uint8_t *scratch,uint32_t bytes,
                           const uint8_t identity[32],struct pnla_state *animation) {
    struct container_progress progress={animation,0};
#endif
    struct pnl_read_io io;struct pnl_observation observation;(void)program;
    if(bytes!=PNL_CONTAINER_BYTES)return PNL_ARGUMENT;
    io.open=open_existing;io.read=read_existing;io.error=read_error;io.close=close_existing;
    /* This success means only complete ordinary-file validation. The separate
     * late pnl_live_enter gate remains mandatory after all memory checks. */
    return pnl_check_existing(&io,
#ifdef PN_LAUNCH_ANIMATION
        &progress,
#else
        0,
#endif
        scratch,PNL_SCRATCH_BYTES,identity,&observation);
}
int pnl_control_irqs_exact(int mask) {
    uint32_t before;
    __asm__ volatile("mrs %0,cpsr":"=r"(before));
    (void)pn_control_irqs(mask&0xc0);
    return (int)(before&0xc0u);
}

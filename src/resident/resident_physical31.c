#include "resident_physical31.h"
#include "resident31.h"
#include "resident_stock31_platform.h"

enum { COLD=0, READY=1, ACTIVE=2, FAILED=3, RELEASED=4 };
struct pnr_physical31_stats pnr_physical31_stats;
uint32_t pnr_physical31_last_controller, pnr_physical31_last_nand;
const uint32_t pnr_physical31_barrier_kind=2;
struct pnr_physical31_flush_stats pnr_physical31_flush_stats;
struct pnr_physical31_release_stats pnr_physical31_release_stats;
static uint32_t device_object[64], disk_object[64];
static uint32_t driver[64], private_disk[32];
static uint32_t device_handle, disk_handle;

static void clear(void *v,uint32_t n)
{ uint8_t *p=v;while(n--)*p++=0; }
static int32_t fail(uint32_t stage)
{
    pnr_physical31_stats.state=FAILED;
    if(!pnr_physical31_stats.failure_stage)pnr_physical31_stats.failure_stage=stage;
    if(!pnr_stats.fault)pnr_stats.fault=PNR_LOWER_FAULT;
    return -1;
}
static int healthy(void){return !pnr_stats.fault;}
static uint32_t capacity(uint32_t handle)
{return ((uint32_t(*)(uint32_t))PNR31_CAPACITY)(handle);}
static uint32_t geometry(uint32_t *target,uint32_t bytes)
{
    if(!bytes || (bytes&2047))return 0;
    if(((uint32_t(*)(void*,uint32_t))PNR31_GEOMETRY)(target,bytes>>11)!=1)return 0;
    return target[4];
}
static int disk_units(uint32_t handle)
{
    uint32_t info[5];clear(info,sizeof(info));
    if(((int32_t(*)(uint32_t,void*))PNR31_DISK_INFO)(handle,info))return 0;
    uint32_t page=*(const uint16_t *)((const uint8_t *)info+12);
    if(page!=2048u)return 0;
    /* Original driver1037236c..103723dc: native page size, max UINT16 byte
     * chunk rounded down to that size, and logical/native sector ratio-1.
     * Leaving +24 zero makes original DISCARD10370ebc never advance. */
    disk_object[0x20/4]=page; /* includes verified shift0 at +22 */
    disk_object[0x24/4]=(UINT16_MAX>>11)<<11;
    disk_object[0x28/4]=page;
    return 1;
}
uint32_t pnr_physical31_deny_format(void)
{
    pnr_physical31_stats.format_denials++;
    pnr_stats.fault=PNR_DENIED_ENTRY;
    (void)fail(90);
    return 0;
}
int32_t pnr_physical31_setup(uint32_t expected_sectors)
{
    struct pnr_physical31_stats *s=&pnr_physical31_stats;
    if(s->state!=COLD || !healthy() || !expected_sectors)return fail(1);
    s->state=ACTIVE;
    clear(device_object,sizeof(device_object));clear(disk_object,sizeof(disk_object));
    clear(driver,sizeof(driver));clear(private_disk,sizeof(private_disk));
    device_handle=(uint32_t)(uintptr_t)device_object;
    disk_handle=(uint32_t)(uintptr_t)disk_object;
    /* Recovered original OS3.1 option, not a new NAND partition or extent. */
    ((void(*)(uint32_t))PNR31_SET_OPTION)(0x00400000u);
    if(((int32_t(*)(void*,uint32_t))PNR31_DEVICE_INIT)(device_object,0) || !healthy())return fail(2);
    if(device_object[4]!=PNR31_CONTROLLER || device_object[5]!=0x00400000u ||
       device_object[6]!=0 || device_object[7]!=UINT32_MAX)return fail(3);
    s->fim=((uint32_t(*)(void*,uint32_t))PNR31_FIM_CREATE)(&device_handle,0);
    if(!s->fim || !healthy())return fail(4);
    uint32_t blocks=*(const uint32_t *)(uintptr_t)(s->fim+0x20u);
    if(!blocks)return fail(5);
    disk_object[4]=(uint32_t)(uintptr_t)device_object;
    disk_object[7]=blocks;
    disk_object[0x78/4]=1000;disk_object[0x7c/4]=3000;disk_object[0x80/4]=1000;
    *(uint16_t *)((uint8_t *)disk_object+0x84)=32;
    s->fml=((uint32_t(*)(void*,uint32_t,uint32_t,uint32_t,uint32_t))PNR31_FML_CREATE)
        (&disk_handle,s->fim,0,0,blocks);
    if(!s->fml || !healthy())return fail(6);
    disk_object[2]=s->fml;
    s->vbf=((uint32_t(*)(uint32_t))PNR31_VBF_CREATE)(s->fml);
    if(!s->vbf || !healthy())return fail(7);
    disk_object[3]=s->vbf;
    if(!disk_units(s->vbf) || !healthy())return fail(9);
    s->capacity_bytes=capacity(s->vbf);
    s->sectors=geometry(disk_object+0x34/4,s->capacity_bytes);
    if(!healthy() || s->sectors!=expected_sectors || s->sectors>s->capacity_bytes/2048u)return fail(8);
    driver[2]=(uint32_t)(uintptr_t)disk_object;
    *(uint32_t *)PNR31_FX_DRIVER_SLOT=(uint32_t)(uintptr_t)driver;
    uint32_t *descriptor=(uint32_t *)PNR31_FX_DESCRIPTOR;
    uint32_t *registry=(uint32_t *)PNR31_FX_REGISTRY;
    uint32_t *mount=(uint32_t *)PNR31_FX_MOUNT;
    clear(descriptor,44);descriptor[0]=PNR31_FX_OP0;descriptor[1]=PNR31_FX_OP1;
    descriptor[2]=PNR31_FX_OP2;descriptor[3]=PNR31_FX_OP3;descriptor[4]=PNR31_FX_OP4;
    descriptor[6]=1;descriptor[9]=0x00307866;descriptor[10]=0x00007866;
    clear(registry,36);registry[0]=1;registry[4]=(uint32_t)(uintptr_t)private_disk;
    registry[5]=(uint32_t)(uintptr_t)descriptor;registry[7]=0x00307866;
    clear(mount,40);mount[3]=1;
    s->state=READY;return 0;
}
int32_t pnr_physical31_rebuild(void *unused)
{
    (void)unused;
    struct pnr_physical31_stats *s=&pnr_physical31_stats;
    if(s->state!=READY || !healthy() || !s->fml || !s->vbf)return fail(20);
    s->state=ACTIVE;
    uint32_t handle=s->vbf;s->vbf=0;disk_object[3]=0;
    if(((int32_t(*)(uint32_t))PNR31_VBF_DESTROY)(handle) || !healthy())return fail(21);
    handle=((uint32_t(*)(uint32_t))PNR31_VBF_CREATE)(s->fml);
    if(!handle || !healthy())return fail(22);
    if(!disk_units(handle) || !healthy())return fail(24);
    uint32_t bytes=capacity(handle),g[5];
    clear(g,sizeof(g));
    uint32_t sectors=geometry(g,bytes);
    if(!healthy() || bytes!=s->capacity_bytes || sectors!=s->sectors)return fail(23);
    s->vbf=handle;disk_object[3]=handle;s->syncs++;s->state=READY;return 0;
}
int32_t pnr_physical31_complete(void *unused)
{
    (void)unused;
    struct pnr_physical31_stats *s=&pnr_physical31_stats;
    if(s->state!=READY || !healthy() || !s->fml || !s->vbf)return fail(30);
    s->state=ACTIVE;
    /* Original NTM10388b08 returns this static interface after setting its
     * controller option;10388bfc selects aperture81000000 for chip1. */
    const uint32_t *interface=(const uint32_t *)PNR31_NTM_INTERFACE;
    if(interface[0]!=PNR31_CONTROLLER || interface[1]!=PNR31_APERTURE ||
       (interface[2]&65535u)!=1u)return fail(31);
    pnr_physical31_last_controller=*(volatile const uint32_t *)PNR31_CONTROLLER;
    if(!PNR31_CONTROLLER_ACTIVE(pnr_physical31_last_controller))return fail(32);
    /* Original NTM writes call103898e8 for controller completion, then
     *10388a88 for ready+error+write-protect status. The latter's loop-free
     * single sample is10388ec4. Apply its exact success mask, without its
     * old scheduler-tick polling loop. Any incomplete result is terminal. */
    uint32_t status=0;
    ((void(*)(const void*,uint32_t*))PNR31_NAND_SAMPLE)(interface,&status);
    pnr_physical31_last_nand=status;
    if((status&0xc1u)!=0x40u || !healthy())return fail(33);
    s->syncs++;s->state=READY;return 0;
}
int32_t pnr_physical31_flush_file(int32_t fd)
{
    struct pnr_physical31_stats *s=&pnr_physical31_stats;
    struct pnr_physical31_flush_stats *f=&pnr_physical31_flush_stats;
    if(s->state!=READY || !healthy() || fd<0 || (uint32_t)fd>UINT16_MAX) return fail(40);
    s->state=ACTIVE;
    if(((int32_t(*)(void))PNR31_REL_READY)() || !healthy()) return fail(41);
    uint32_t file=0,context=0;
    int32_t rc=((int32_t(*)(uint16_t,uint32_t*,uint32_t*))PNR31_REL_RESOLVE)((uint16_t)fd,&file,&context);
    if(rc || !healthy()) return fail(42);
    /* The successful resolver holds the original volume context. Admit only
     * our private arena and release via the original companion, as public
     * flush does. This inspection neither bypasses the public commit entry
     * nor writes the native policy. */
    if((context&3u) || context<PNR_PRIVATE_LO ||
       context>PNR_PRIVATE_LIMIT-0x224u) return fail(43);
    f->context=context;f->flags=*(const uint16_t *)(uintptr_t)(context+12u);
    if((file&3u) || file<PNR_PRIVATE_LO || file>PNR_PRIVATE_LIMIT-2u) {
        /* Successful resolution above acquired this valid context while the
         * runtime was healthy. An invalid file output must not abandon that
         * ownership. Pair it exactly once through the original companion;
         * keep failure terminal, including a failed or incomplete release.
         * Existing heap/lock faults and invalid contexts remain quarantined:
         * no unproven release, close, reset, or global clearing is attempted. */
        f->file_flags=0;
        rc=((int32_t(*)(uint32_t))PNR31_REL_RELEASE)(context);
        if(rc!=1 || !healthy()) return fail(44);
        return fail(43);
    }
    f->file_flags=*(const uint16_t *)(uintptr_t)file;
    rc=((int32_t(*)(uint32_t))PNR31_REL_RELEASE)(context);
    if(rc!=1 || !healthy()) return fail(44);
    if(f->flags!=0xfa7u || !(f->file_flags&4u)) return fail(45);
    rc=((int32_t(*)(int32_t))PNR31_REL_FLUSH)(fd);
    if(rc || !healthy()) return fail(46);
    if(*(const uint16_t *)(uintptr_t)(context+12u)!=f->flags) return fail(47);
    if(f->flushes!=UINT32_MAX) f->flushes++;
    s->state=READY;return 0;
}
int32_t pnr_physical31_sync(void *unused)
{ return pnr_physical31_complete(unused); }

static int private_extent(uint32_t address,uint32_t bytes)
{
    return !(address&3u) && address>=PNR_PRIVATE_LO &&
        address<=PNR_PRIVATE_LIMIT && bytes<=PNR_PRIVATE_LIMIT-address;
}
int32_t pnr_physical31_release(void)
{
    struct pnr_physical31_stats *s=&pnr_physical31_stats;
    struct pnr_physical31_release_stats *r=&pnr_physical31_release_stats;
    /* One exact device, disk zero and VBF slot zero were created by setup.
     * Reject foreign or partial ownership before dereferencing a handle. */
    if(s->state!=READY || !healthy() || r->started ||
       !pnr_runtime_consistent()) return fail(50);
#if defined(PN_RESIDENT_FORMAT3)
    if(pnr_format3.state!=PNR3_CLOSED || pnr_format3.busy ||
       pnr_format3.file.fd!=-1) return fail(51);
#else
    return fail(51);
#endif
    if(!private_extent(s->fim,0x40u) || !private_extent(s->fml,0x28u) ||
       s->vbf!=PNR31_VBF_SLOT ||
       !private_extent(*(const uint32_t *)(uintptr_t)s->vbf,0xa4cu) ||
       *(const uint32_t *)PNR31_FIM_SLOT!=s->fim ||
       *(const uint32_t *)PNR31_FML_SLOT!=s->fml ||
       *(const uint32_t *)PNR31_FML_CURRENT_SLOT!=s->fml ||
       *(const uint16_t *)PNR31_FML_COUNT_SLOT!=1u ||
       *(const uint16_t *)(uintptr_t)(s->fim+0x38u)!=0u ||
       *(const uint16_t *)(uintptr_t)(s->fml+0x20u)!=0u ||
       *(const uint32_t *)(uintptr_t)(s->fml+0x24u)!=0u ||
       *(const uint32_t *)(uintptr_t)(s->fim+8u)!=PNR31_FIM_CALLBACK ||
       disk_object[2]!=s->fml || disk_object[3]!=s->vbf) return fail(52);
    if(pnr_physical31_complete(0)) return -1;
    r->started=1;r->original_vbf=s->vbf;r->original_fml=s->fml;r->original_fim=s->fim;
    r->heap_before=pnr_stats.heap_live;r->locks_before=pnr_stats.locks_live;
    s->state=ACTIVE;
    r->vbf_result=((int32_t(*)(uint32_t))PNR31_VBF_DESTROY)(s->vbf);
    if(r->vbf_result || !healthy() || !pnr_runtime_consistent() ||
       *(const uint32_t *)PNR31_VBF_SLOT || *(const uint32_t *)PNR31_VBF_AUX_SLOT) return fail(53);
    s->vbf=0;disk_object[3]=0;r->completed_stage=1;
    r->fml_result=((int32_t(*)(uint32_t))PNR31_FML_DESTROY)(s->fml);
    if(r->fml_result || !healthy() || !pnr_runtime_consistent() ||
       *(const uint32_t *)PNR31_FML_SLOT || *(const uint32_t *)PNR31_FML_AUX_SLOT ||
       *(const uint16_t *)PNR31_FML_COUNT_SLOT || *(const uint32_t *)PNR31_FML_CURRENT_SLOT) return fail(54);
    s->fml=0;disk_object[2]=0;r->completed_stage=2;
    r->fim_result=((int32_t(*)(uint32_t))PNR31_FIM_DESTROY)(s->fim);
    if(r->fim_result || !healthy() || !pnr_runtime_consistent() ||
       *(const uint32_t *)PNR31_FIM_SLOT) return fail(55);
    s->fim=0;r->completed_stage=3;
    /* Original NTM destruction releases software state, not NAND ready. Use
     * the original loop-free status sample once more after the last owner. */
    const uint32_t *interface=(const uint32_t *)PNR31_NTM_INTERFACE;
    if(interface[0]!=PNR31_CONTROLLER || interface[1]!=PNR31_APERTURE ||
       (interface[2]&65535u)!=1u) return fail(56);
    pnr_physical31_last_controller=*(volatile const uint32_t *)PNR31_CONTROLLER;
    if(!PNR31_CONTROLLER_ACTIVE(pnr_physical31_last_controller)) return fail(57);
    uint32_t status=0;
    ((void(*)(const void*,uint32_t*))PNR31_NAND_SAMPLE)(interface,&status);
    pnr_physical31_last_nand=status;
    if((status&0xc1u)!=0x40u || !healthy()) return fail(58);
    driver[2]=0;device_handle=0;disk_handle=0;
    r->heap_after=pnr_stats.heap_live;r->locks_after=pnr_stats.locks_live;
    r->completed_stage=4;s->state=RELEASED;return 0;
}

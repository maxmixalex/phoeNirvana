/* Opt-in read-only observation on the separately owned diagnostic mount.
 * Original3.1 operation table slot23; never linked into a production runtime.
 * ABI established from the exact pinned raw's 0x10395410..0x10395630 code.
 */
#ifndef PHOE_PHYSICAL_CAPACITY_H
#define PHOE_PHYSICAL_CAPACITY_H
static void pnr_capacity_observe(uint32_t index) {
    volatile uint32_t *r=(volatile uint32_t *)(0x11133000u+32u*index);
    uint8_t per_cluster=0;uint16_t sector_bytes=0;
    uint32_t available=0,total=0;
    for(uint32_t i=0;i<8;i++)r[i]=0;
    r[0]=0x3343504eu;
    int32_t rc=((int32_t(*)(uint16_t,uint8_t*,uint16_t*,uint32_t*,uint32_t*))
        0x10395410u)(0,&per_cluster,&sector_bytes,&available,&total);
    r[1]=(uint32_t)rc;r[2]=per_cluster;r[3]=sector_bytes;
    r[4]=available;r[5]=total;r[6]=26;r[7]=1;
}
#endif

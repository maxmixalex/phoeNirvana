#include "stock31_selected.h"
#ifndef PN_STOCK31_SIGNATURE
#error Exact_stock31_selection_required
#endif
const uint32_t pn_stock31_identity[3] = {
    PN_STOCK31_SIGNATURE, PN_STOCK31_PRODUCT, PN_STOCK31_RAM
};
const uint32_t pn_stock31_entry_points[8] = {
    PN_STOCK31_MOUNT, PN_STOCK31_UNMOUNT, PN_STOCK31_OPEN, PN_STOCK31_READ,
    PN_STOCK31_WRITE, PN_STOCK31_SEEK, PN_STOCK31_CLOSE, PN_STOCK31_FLUSH
};
int pn_stock31_matches(uint32_t signature, uint32_t product, uint32_t ram_bytes)
{
    return signature==PN_STOCK31_SIGNATURE && product==PN_STOCK31_PRODUCT &&
           ram_bytes==PN_STOCK31_RAM;
}
int32_t pn_stock31_open_readonly(uint32_t drive, const char *path)
{
    if(drive>65535 || !path || !path[0]) return -1;
    return ((int32_t(*)(uint16_t,const char*,uint16_t,uint16_t))PN_STOCK31_OPEN)
           ((uint16_t)drive,path,0,0);
}
int32_t pn_stock31_read(int32_t fd, void *data, uint32_t bytes)
{
    if(fd<0 || fd>65535 || !data || !bytes || bytes>8192) return -1;
    return ((int32_t(*)(int32_t,void*,int32_t))PN_STOCK31_READ)(fd,data,(int32_t)bytes);
}
int32_t pn_stock31_seek(int32_t fd, int32_t offset, uint32_t whence)
{
    if(fd<0 || fd>65535 || whence>2) return -1;
    return ((int32_t(*)(int32_t,int32_t,int16_t))PN_STOCK31_SEEK)(fd,offset,(int16_t)whence);
}
int32_t pn_stock31_close(int32_t fd)
{
    if(fd<0 || fd>65535) return -1;
    return ((int32_t(*)(int32_t))PN_STOCK31_CLOSE)(fd);
}

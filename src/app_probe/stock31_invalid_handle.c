#include "stock31_selected.h"
#include "rel31_file_service.h"
#include "pnst_rel31_io.h"

struct result {
    uint32_t magic, version, done, matches;
    int32_t read_result, seek_result, close_result;
    uint32_t untouched, adapter_negatives;
};
static int32_t unused_lower_sync(void *unused)
{
    (void)unused;
    return -1;
}
uint32_t pn_stock31_invalid_handle(struct result *r, uint32_t signature,
                                  uint32_t product, uint32_t ram_bytes)
{
    uint8_t data[32]; uint32_t i;
    struct pnsc_api api;
    struct pnsc_rel31_owner owner;
    const struct pnst_rel31_native *native=pnst_rel31_pinned_native();
    r->magic=0x504e3341; r->version=1; r->done=0;
    r->matches=(uint32_t)pn_stock31_matches(signature,product,ram_bytes);
    if(!r->matches) return 1;
    if(pnsc_rel31_configure(&api,&owner,unused_lower_sync,0,1)) return 2;
    for(i=0;i<sizeof(data);i++) data[i]=0x7a;
    /* Positive but independently checked outside the actual native table.
     * No open, write, flush, mount or unmount operation is attempted. */
    r->read_result=native->read(32767,data,sizeof(data));
    r->seek_result=native->seek(32767,0,0);
    r->close_result=api.close(32767);
    r->untouched=1;
    for(i=0;i<sizeof(data);i++) if(data[i]!=0x7a) r->untouched=0;
    r->adapter_negatives=(pn_stock31_read(-1,data,32)==-1 &&
        pn_stock31_read(65536,data,32)==-1 && pn_stock31_read(0,data,8193)==-1 &&
        pn_stock31_seek(0,0,3)==-1 && pn_stock31_close(-1)==-1);
    r->done=1;
    return !(r->read_result<0 && r->seek_result<0 && r->close_result<0 &&
             r->untouched && r->adapter_negatives);
}

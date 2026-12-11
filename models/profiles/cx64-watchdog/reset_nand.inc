/* Read-only host proof. Hash the complete COW view and exact controller+bitmap.
 * Do not reinitialize NAND, clear dirty flags, issue commands or commit writes.
 */
#include "reset_audit.h"
#include "reset_hash/Sha256.h"
extern "C" int pncx_nand_reset_evidence(struct pncx_nand_reset_evidence *out) {
    if(!out || !nand_data || pncx_nand_mutation_in_progress || !nand_controller_known || nand_cx_address_remaining ||
       nand.state==0x80 || nand.state==0x60 || nand.metrics.page_size!=2112 ||
       nand.metrics.num_pages!=65536 || nand.metrics.log2_pages_per_block!=6)return 0;
    memset(out,0,sizeof *out);out->raw_bytes=2112u*65536u;
    out->controller_known=1;out->remaining_address_bytes=nand_cx_address_remaining;
    for(unsigned i=0;i<2048;i++)out->dirty_blocks+=!!nand.nand_block_modified[i];
    CSha256 hash;Sha256_Init(&hash);Sha256_Update(&hash,nand_data,out->raw_bytes);Sha256_Final(&hash,out->media_sha256);
    Sha256_Init(&hash);Sha256_Update(&hash,(const Byte *)&nand,sizeof nand);Sha256_Final(&hash,out->controller_sha256);
    return 1;
}

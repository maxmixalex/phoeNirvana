/* Pure observation of persistent bytes and volatile controller fields. */
extern "C" bool pn_si34_export_nand(const char *path) {
    if(!nand_data || nand.metrics.page_size!=2112 || nand.metrics.num_pages!=65536)return false;
    FILE *f=fopen(path,"wx");if(!f)return false;
    size_t size=size_t(nand.metrics.page_size)*nand.metrics.num_pages;
    bool ok=fwrite(nand_data,1,size,f)==size && fflush(f)==0 && !ferror(f) && fsync(fileno(f))==0;
    if(fclose(f)!=0)ok=false;
    return ok;
}
extern "C" void pn_si34_controller_json(FILE *f) {
    unsigned dirty=0;for(unsigned i=0;i<2048;++i)dirty+=nand.nand_block_modified[i]?1:0;
    fprintf(f,"{\"state\":%d,\"row\":%u,\"column\":%u,\"address_state\":%u,\"area_pointer\":%u,"
      "\"buffer_position\":%d,\"remaining_address_bytes\":%d,\"known\":%s,\"writable\":%s,"
      "\"dirty_blocks\":%u,\"phx_operation\":%u,\"phx_op_size\":%u,\"phx_ram_address\":%u,\"phx_ecc\":%u}",
      nand.state,nand.nand_row,nand.nand_col,nand.nand_addr_state,nand.nand_area_pointer,nand.nand_buffer_pos,
      nand_cx_address_remaining,nand_controller_known?"true":"false",nand.nand_writable?"true":"false",
      dirty,nand.phx.operation,nand.phx.op_size,nand.phx.ram_address,nand.phx.ecc);
}


/* Diagnostic byte comparison before the first guest instruction. The source
 * is opened read-only and guest/controller memory is never changed here. */
extern "C" bool pnsi_physical_initial_media_matches() {
    const char *path=getenv("PN_AUDIT_SNAPSHOT_FLASH");
    if (!path || !nand_data) return false;
    FILE *file=fopen(path,"rb");
    if (!file) return false;
    const uint64_t bytes=uint64_t(nand.metrics.page_size)*nand.metrics.num_pages;
    uint8_t buffer[65536];bool valid=bytes==138412032u;
    for (uint64_t offset=0;valid && offset<bytes;) {
        size_t n=std::min<uint64_t>(sizeof(buffer),bytes-offset);
        valid=fread(buffer,1,n,file)==n && !memcmp(buffer,nand_data+offset,n);
        offset+=n;
    }
    if (valid) valid=fgetc(file)==EOF && !ferror(file);
    if (fclose(file)) valid=false;
    return valid;
}

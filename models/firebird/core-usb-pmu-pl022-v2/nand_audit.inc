// Host-only instrumentation for the pinned Firebird legacy CX/CM backend.
// Does not claim physical device semantics. Snapshot format stays unchanged.
#include <map>
#include <tuple>
#include <inttypes.h>
#include <unistd.h>
static FILE *pn_audit_file;
static bool pn_audit_checked;
static bool pn_audit_overflow;
static size_t pn_audit_site_limit = 65536;
static uint64_t pn_audit_seq, pn_audit_cmds[256], pn_audit_programs, pn_audit_erases;
static uint32_t pn_audit_addr, pn_audit_value, pn_audit_width;
static int pn_audit_pending;
static std::map<std::tuple<uint32_t,uint32_t,uint32_t>,uint64_t> pn_audit_cp15_sites;
static std::map<std::tuple<uint32_t,uint32_t,uint32_t>,uint64_t> pn_audit_ctl_sites;
static bool pn_audit_readonly() {
#ifdef PN_SYNTHETIC_WRITEBACK_TEST
    /* Compiled only in the isolated synthetic fault-injection executable. */
    return getenv("PN_NAND_READONLY") && strcmp(getenv("PN_NAND_READONLY"),"1")==0;
#else
    /* Normal model binary cannot write back into its input, even if the caller
     * forgets an environment flag. Export a separate compact COW delta instead. */
    return true;
#endif
}
static uint32_t pn_audit_dirty() {
    uint32_t n=0; for(unsigned i=0;i<2048;i++) n+=!!nand.nand_block_modified[i];return n;
}
static void pn_audit_export_delta() {
    const char *p=getenv("PN_NAND_DELTA");if(!p)return;
    if(!nand_data){fputs("NAND delta unavailable after deinitialization\n",stderr);_exit(92);}
    FILE *f=fopen(p,"wx");if(!f){perror("PN_NAND_DELTA");_exit(92);}
    const uint32_t blocks=nand.metrics.num_pages>>nand.metrics.log2_pages_per_block;
    const uint32_t blocksize=nand.metrics.page_size<<nand.metrics.log2_pages_per_block;
    uint32_t count=0;for(uint32_t b=0;b<blocks;b++)count+=!!nand.nand_block_modified[b];
    // Pinned x86 host little-endian format. Contains complete final raw dirty blocks.
    uint32_t header[]={nand.metrics.page_size,nand.metrics.num_pages,nand.metrics.log2_pages_per_block,count};
    bool ok=fwrite("PNDELTA1",8,1,f)==1&&fwrite(header,sizeof header,1,f)==1;
    for(uint32_t b=0;b<blocks;b++)if(nand.nand_block_modified[b])
        ok=ok&&fwrite(&b,sizeof b,1,f)==1&&fwrite(nand_data+uint64_t(b)*blocksize,blocksize,1,f)==1;
    if(!ok||fflush(f)||ferror(f)||fclose(f)){fputs("NAND delta output failed\n",stderr);_exit(92);}
    if(pn_audit_file)fprintf(pn_audit_file,"{\"kind\":\"delta-export-complete\",\"dirty_blocks\":%u,\"raw_block_bytes\":%u}\n",count,blocksize);
}
static void pn_audit_finish() {
    if(!pn_audit_file)return;
    pn_audit_export_delta();
    fprintf(pn_audit_file,"{\"kind\":\"audit-coverage\",\"complete\":%s,\"overflow\":%s,\"maximum_sites_per_map\":%zu}\n",pn_audit_overflow?"false":"true",pn_audit_overflow?"true":"false",pn_audit_site_limit);
    fprintf(pn_audit_file,"{\"kind\":\"summary\",\"seq\":%" PRIu64 ",\"program_attempts\":%" PRIu64 ",\"erase_attempts\":%" PRIu64 ",\"dirty_blocks\":%u,\"commands\":{",++pn_audit_seq,pn_audit_programs,pn_audit_erases,pn_audit_dirty());
    bool first=true;for(unsigned i=0;i<256;i++)if(pn_audit_cmds[i]){fprintf(pn_audit_file,"%s\"%02x\":%" PRIu64,first?"":",",i,pn_audit_cmds[i]);first=false;}
    fputs("}}\n",pn_audit_file);
    for(const auto &x:pn_audit_cp15_sites)fprintf(pn_audit_file,"{\"kind\":\"cp15-write-site\",\"pc_raw\":%u,\"insn\":%u,\"value\":%u,\"count\":%" PRIu64 "}\n",std::get<0>(x.first),std::get<1>(x.first),std::get<2>(x.first),x.second);
    for(const auto &x:pn_audit_ctl_sites)fprintf(pn_audit_file,"{\"kind\":\"smc-write-site\",\"pc_raw\":%u,\"address\":%u,\"value\":%u,\"count\":%" PRIu64 "}\n",std::get<0>(x.first),std::get<1>(x.first),std::get<2>(x.first),x.second);
    if(fflush(pn_audit_file)||fclose(pn_audit_file))_exit(91);pn_audit_file=nullptr;
}
static bool pn_audit_on() {
    if(!pn_audit_checked){
        pn_audit_checked=true;
        if(const char *p=getenv("PN_NAND_AUDIT")){
            // Exclusive create prevents accidental audit-evidence overwrite.
            pn_audit_file=fopen(p,"wx");if(!pn_audit_file){perror("PN_NAND_AUDIT");exit(90);}
            setvbuf(pn_audit_file,nullptr,_IOLBF,0);atexit(pn_audit_finish);
            if(const char *v=getenv("PN_NAND_AUDIT_MAX_SITES")) {
                char *end=nullptr;errno=0;unsigned long n=strtoul(v,&end,10);
                if(errno || !end || *end || !n || n>65536) { fputs("Invalid audit site limit\n",stderr);exit(94); }
                pn_audit_site_limit=n;
            }
            fputs("{\"kind\":\"audit-start\",\"schema\":\"legacy-cm-nand-audit/1\",\"scope\":\"legacy-cx-cm-nand\",\"pc_convention\":\"raw-arm-reg15-at-hook-not-normalized\",\"mutation_semantics_changed\":false,\"physical_equivalence_claimed\":false,\"trace_reads\":\"command-count-only\",\"spi_cx2_covered\":false}\n",pn_audit_file);
        }
    }return pn_audit_file;
}
static void pn_audit_event(const char *kind,uint32_t value) {
    if(!pn_audit_on())return;
    fprintf(pn_audit_file,"{\"kind\":\"%s\",\"seq\":%" PRIu64 ",\"pc_raw\":%u,\"value\":%u,\"state\":%d,\"row\":%u,\"column\":%u,\"dirty_blocks\":%u,\"pending_address_bytes_observed_on_previous_cx_write\":%d}\n",kind,++pn_audit_seq,arm.reg[15],value,nand.state,nand.nand_row,nand.nand_col,pn_audit_dirty(),pn_audit_pending);
}
static void pn_audit_mmio(uint32_t addr,uint32_t value,uint32_t width) {
    pn_audit_addr=addr;pn_audit_value=value;pn_audit_width=width;
}
static void pn_audit_command(uint8_t command) {
    if(!pn_audit_on())return;++pn_audit_cmds[command];
    if(command==0x80||command==0x10||command==0x60||command==0xd0||command==0xff)pn_audit_event("nand-command",command);
}
static void pn_audit_mutation(const char *op,uint32_t row,uint32_t col,uint32_t len,const uint8_t *data) {
    if(!pn_audit_on())return;
    if(data)++pn_audit_programs;else ++pn_audit_erases;
    const uint64_t start=uint64_t(row)*nand.metrics.page_size+col,total=uint64_t(nand.metrics.page_size)*nand.metrics.num_pages;
    if(!nand_data||start>total||len>total-start){pn_audit_event("invalid-mutation-range",len);error("NAND audit detected out-of-range model mutation");}
    uint64_t changed=0,main_changed=0,oob_changed=0,zero_to_one=0;
    uint32_t before=2166136261u,after=2166136261u;
    const uint32_t main_size=nand.metrics.page_size&~0x7fu;
    for(uint32_t i=0;i<len;i++){
        uint8_t a=nand_data[start+i],b=data?(a&data[i]):0xff;
        before=(before^a)*16777619u;after=(after^b)*16777619u;
        if(data&&(data[i]&~a))++zero_to_one;
        if(a!=b){++changed;if((col+i)%nand.metrics.page_size>=main_size)++oob_changed;else ++main_changed;}
    }
    uint32_t block=row>>nand.metrics.log2_pages_per_block;
    uint32_t blockrow=block<<nand.metrics.log2_pages_per_block;
    uint64_t bbm0=uint64_t(blockrow)*nand.metrics.page_size+main_size;
    uint64_t bbm1=bbm0+nand.metrics.page_size;
    fprintf(pn_audit_file,"{\"kind\":\"mutation-intent\",\"seq\":%" PRIu64 ",\"operation\":\"%s\",\"pc_raw\":%u,\"cpsr_low28\":%u,\"mmu_control\":%u,\"mmio_address\":%u,\"mmio_value\":%u,\"mmio_width\":%u,\"row\":%u,\"column\":%u,\"block\":%u,\"raw_offset\":%" PRIu64 ",\"bytes\":%u,\"predicted_changed_bytes\":%" PRIu64 ",\"predicted_main_changed\":%" PRIu64 ",\"predicted_oob_changed\":%" PRIu64 ",\"attempted_zero_to_one_bytes\":%" PRIu64 ",\"before_fnv1a32\":%u,\"predicted_after_fnv1a32\":%u,\"first_page_oob0_before\":%u,\"second_page_oob0_before\":%u,\"write_enabled\":%s}\n",++pn_audit_seq,op,arm.reg[15],arm.cpsr_low28,arm.control,pn_audit_addr,pn_audit_value,pn_audit_width,row,col,block,start,len,changed,main_changed,oob_changed,zero_to_one,before,after,nand_data[bbm0],nand_data[bbm1],nand.nand_writable?"true":"false");
}
static void pn_audit_count(std::map<std::tuple<uint32_t,uint32_t,uint32_t>,uint64_t> &sites,
                           const std::tuple<uint32_t,uint32_t,uint32_t> &key,const char *which) {
    auto it=sites.find(key);
    if(it!=sites.end()) { ++it->second;return; }
    if(sites.size()>=pn_audit_site_limit) {
        pn_audit_overflow=true;
        fprintf(pn_audit_file,"{\"kind\":\"audit-capacity-exceeded\",\"map\":\"%s\",\"pc_raw\":%u,\"code_or_address\":%u,\"value\":%u,\"effect_executed\":false}\n",which,std::get<0>(key),std::get<1>(key),std::get<2>(key));
        // atexit writes an explicit incomplete-coverage footer. No guest effect follows.
        exit(93);
    }
    sites.emplace(key,1);
}
extern "C" void pn_audit_cp15(uint32_t insn,uint32_t value) {
    if(!pn_audit_on())return;
    pn_audit_count(pn_audit_cp15_sites,std::make_tuple(uint32_t(arm.reg[15]),insn,value),"cp15");
}
extern "C" void pn_audit_controller(uint32_t addr,uint32_t value) {
    if(!pn_audit_on())return;
    pn_audit_count(pn_audit_ctl_sites,std::make_tuple(uint32_t(arm.reg[15]),addr,value),"smc");
}

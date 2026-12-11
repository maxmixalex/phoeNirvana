/* Read-only gateway observation for the original physical storage model.
 * No host sector, file, heap, or lock transport exists in this profile.
 * The mutation guard asserts ownership in the MODEL; it is not a hardware
 * isolation mechanism or a substitute for ordinary-file consistency checks.
 */
static bool pnsi_configured, pnsi_failed;
static uint32_t pnr_private_ttbr, pnr_forbidden_transport;
extern "C" bool pnsi_physical_initial_media_matches();

static bool pnsi_guest_bytes(uint32_t address, unsigned char *buffer, uint32_t n, bool write_guest) {
    if (write_guest || address < 0x10000000 || address >= 0x20000000 || n > 0x20000000-address)
        return false;
    while (n) {
        uint32_t count=std::min(n,1024u-(address&1023u));
        uint8_t status=0;
        uint32_t pa=mmu_translate(address,false,nullptr,&status);
        if (status || pa<0x10000000 || pa>=0x12000000 || count>0x12000000-pa) return false;
        void *p=phys_mem_ptr(pa,count);
        if (!p) return false;
        memcpy(buffer,p,count); address+=count;buffer+=count;n-=count;
    }
    return true;
}
#include "gateway_observe.inc"

static bool pnsi_configure() {
    pnsi_configured=true;
    const bool media_matches=pnsi_physical_initial_media_matches();
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"si34-initial-physical-media\",\"exact_input_bytes\":%s}\n",
        media_matches?"true":"false");
    if (!media_matches) return false;
    for (const char *name: {"PN_SI3_RPC_PC","PN_SI3_RPC_READ_FD","PN_SI3_RPC_WRITE_FD","PN_SI3_EXPECT_GENERATION"})
        if (getenv(name)) return false;
    auto pinned=[](const char *name,uint32_t lo,uint32_t hi,uint32_t alignment,uint32_t &out) {
        const char *s=getenv(name);char *end=nullptr;
        if (!s || !*s || *s=='-' || *s=='+') return false;
        unsigned long value=strtoul(s,&end,0);
        if (!end || *end || value<lo || value>=hi || (value&(alignment-1))) return false;
        out=uint32_t(value);return true;
    };
    return pinned("PN_SI3_PRIVATE_TTBR",0x1153c000,0x1173c000,16384,pnr_private_ttbr) &&
        pinned("PN_SI3_GATE_PC",0x11538000,0x1153c000,4,pnsg_inner_frame.entry) &&
        pinned("PN_SI3_OUTER_PC",0x11538000,0x1153c000,4,pnsg_outer_frame.entry) &&
        pinned("PN_SI34_FORBID_RPC_PC",0x11e00000,0x11e10000,4,pnr_forbidden_transport);
}
static bool pnsi_storage_instruction(uint32_t pc) {
    if (pnsi_failed) {exiting=true;return true;}
    if (!pnsi_configured && !pnsi_configure()) {
        stop_reason="si34-physical-observer-config-failed";pnsi_failed=true;exiting=true;return true;
    }
    if (pc==pnr_forbidden_transport) {
        stop_reason="si34-forbidden-host-storage-transport";pnsi_failed=true;exiting=true;return true;
    }
    return pnsg_observe(pc);
}
extern "C" bool pnsi_physical_nand_write_allowed() {
    bool valid=pnsi_configured && !pnsi_failed && pnsg_inner_frame.active && pnsg_outer_frame.active &&
        arm.translation_table_base==pnr_private_ttbr && (arm.control&1u) &&
        (get_cpsr()&0xc0u)==0xc0u && (get_cpsr()&31u)!=16u;
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"si34-physical-mutation-owner\",\"allowed\":%s,\"pc_raw\":%u,\"ttbr\":%u,\"cpsr\":%u}\n",
        valid?"true":"false",arm.reg[15],arm.translation_table_base,get_cpsr());
    if (!valid) {stop_reason="si34-physical-mutation-outside-resident";pnsi_failed=true;exiting=true;}
    return valid;
}

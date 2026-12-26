/* Host-only synchronous storage transport. No physical device access.
 * Included into the interpreter frontend by build_si2_model.py.
 */
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
static int pnsi_read_fd = -1, pnsi_write_fd = -1;
static uint32_t pnsi_rpc_pc, pnsi_sequence;
static uint32_t pnsi_generation;
static uint64_t pnsi_rpc_count[5];
static bool pnsi_configured, pnsi_have_generation, pnsi_failed;
static bool pnsi_transfer_all(void *p, size_t n, bool sending) {
    auto b = static_cast<unsigned char *>(p);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    while (n) {
        int fd=sending?pnsi_write_fd:pnsi_read_fd;
        pollfd ready={fd,short(sending?POLLOUT:POLLIN),0};
        const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
        if(remaining<=0)return false;
        int waited=poll(&ready,1,int(remaining));
        if(waited<0 && errno==EINTR)continue;
        if(waited<=0 || (ready.revents&(POLLERR|POLLNVAL)))return false;
        ssize_t got = sending ? write(fd,b,n) : read(fd,b,n);
        if (got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (got <= 0) return false;
        b += got; n -= size_t(got);
    }
    return true;
}
static bool pnsi_guest_bytes(uint32_t address, unsigned char *buffer, uint32_t n, bool write_guest) {
    if (address < 0x10000000 || address >= 0x20000000 || n > 0x20000000-address) return false;
    while (n) {
        uint32_t count = std::min(n,1024u-(address&1023u));
        uint8_t status=0;
        uint32_t pa=mmu_translate(address,write_guest,nullptr,&status);
        const uint32_t base = 0x10000000u;
        if (status || pa < base || pa-base >= mem_areas[1].size ||
            count > mem_areas[1].size-(pa-base)) return false;
        void *p=phys_mem_ptr(pa,count);
        if (!p) return false;
        if (write_guest) memcpy(p,buffer,count); else memcpy(buffer,p,count);
        address+=count;buffer+=count;n-=count;
    }
    return true;
}
static bool pnsi_configure() {
    pnsi_configured=true;
    const char *pc=getenv("PN_SI2_RPC_PC"), *rd=getenv("PN_SI2_RPC_READ_FD"), *wr=getenv("PN_SI2_RPC_WRITE_FD");
    const char *expected=getenv("PN_SI2_EXPECT_GENERATION");
    if (!pc && !rd && !wr && !expected) return true;
    uint32_t pinned_generation=0;
    if (expected) {
        /* A resume runner may pin the copied, UUID-checked volume generation
         * without manufacturing an extra guest STATUS call. Canonical decimal
         * only; no sign, whitespace, trailing text, truncation, or wrap. */
        if (!*expected || (*expected=='0' && expected[1])) return false;
        for (const char *p=expected; *p; ++p) {
            if (*p<'0' || *p>'9') return false;
            const uint32_t digit=uint32_t(*p-'0');
            if (pinned_generation>(0xffffffffu-digit)/10u) return false;
            pinned_generation=pinned_generation*10u+digit;
        }
    }
    char *end=nullptr;
    unsigned long value=pc?strtoul(pc,&end,0):0;
    if (!pc || !rd || !wr || !end || *end || value<0x11538000 || value>=0x1153c000 || (value&3)) return false;
    pnsi_rpc_pc=uint32_t(value);
    long r=strtol(rd,&end,10);if(*end || r<3 || r>1024)return false;
    long w=strtol(wr,&end,10);if(*end || w<3 || w>1024 || w==r)return false;
    pnsi_read_fd=int(r);pnsi_write_fd=int(w);
    const int rf=fcntl(pnsi_read_fd,F_GETFL),wf=fcntl(pnsi_write_fd,F_GETFL);
    const bool valid=rf>=0 && wf>=0 && signal(SIGPIPE,SIG_IGN)!=SIG_ERR &&
        fcntl(pnsi_read_fd,F_SETFL,rf|O_NONBLOCK)==0 &&
        fcntl(pnsi_write_fd,F_SETFL,wf|O_NONBLOCK)==0;
    if (valid && expected) { pnsi_generation=pinned_generation;pnsi_have_generation=true; }
    return valid;
}
static bool pnsi_storage_instruction(uint32_t pc) {
    /* Never turn an ambiguous reply/commit into a new session or a retry. */
    if (pnsi_failed) { exiting=true;return true; }
    if (!pnsi_configured && !pnsi_configure()) {
        stop_reason="si2-storage-config-failed";pnsi_failed=true;exiting=true;return true;
    }
    if (!pnsi_rpc_pc || pc!=pnsi_rpc_pc) return false;
    uint32_t count=0;
    bool ok=pnsi_guest_bytes(arm.reg[13],reinterpret_cast<unsigned char *>(&count),4,false);
    const uint32_t op=arm.reg[1],lba=arm.reg[2],guest=arm.reg[3];
    ok=ok && op>=1 && op<=4;
    ok=ok && ((op<=2 && count>=1 && count<=4) || (op>=3 && !count && !lba && !guest));
    /* The first READ/STATUS establishes the generation on this UUID-pinned
     * server pipe. A write increment or unchanged sync cannot be checked
     * before that baseline exists. Runtime registration sends STATUS first.
     */
    ok=ok && (pnsi_have_generation || op==1 || op==4);
    ok=ok && pnsi_sequence!=0xffffffffu;
    ok=ok && (op!=2 || pnsi_generation!=0xffffffffu);
    uint32_t bytes=op<=2?count*2048:0;
    unsigned char buffer[8192];
    if (ok && op==2) ok=pnsi_guest_bytes(guest,buffer,bytes,false);
    const uint32_t next_sequence=pnsi_sequence==0xffffffffu?0:pnsi_sequence+1;
    uint32_t request[8]={0x32534e50,1,next_sequence,op,lba,count,bytes,0};
    uint32_t response[8]={};
    if (ok) ok=pnsi_transfer_all(request,sizeof(request),true);
    if (ok && op==2) ok=pnsi_transfer_all(buffer,bytes,true);
    if (ok) ok=pnsi_transfer_all(response,sizeof(response),false);
    if (ok) ok=response[0]==0x32534e50 && response[1]==1 && response[2]==next_sequence &&
        response[3]==0 && response[4]==(op==1?bytes:0) && !response[6] && !response[7];
    if (ok && pnsi_have_generation) {
        if (op==2) ok=response[5]==pnsi_generation+1u;
        else if (op==3) ok=response[5]==pnsi_generation;
        else ok=response[5]>=pnsi_generation;
    }
    if (ok && op==1) ok=pnsi_transfer_all(buffer,bytes,false) && pnsi_guest_bytes(guest,buffer,bytes,true);
    if (!ok) {
        stop_reason="si2-storage-transport-failed";pnsi_failed=true;exiting=true;
        if(trace_file)fprintf(trace_file,"{\"kind\":\"si2-storage-error\",\"pc\":%u,\"op\":%u,\"lba\":%u,\"count\":%u,\"seq\":%u}\n",pc,op,lba,count,next_sequence);
        return true;
    }
    /* Do not advance durable/session observations on a malformed header,
     * short payload, bad guest mapping, or an undelivered write response. */
    pnsi_sequence=next_sequence;
    pnsi_generation=response[5];pnsi_have_generation=true;
    ++pnsi_rpc_count[op];
    if(trace_file && (pnsi_sequence<=64 || op>=3))fprintf(trace_file,
        "{\"kind\":\"si2-storage-call\",\"pc\":%u,\"op\":%u,\"lba\":%u,\"count\":%u,\"seq\":%u,\"generation\":%u}\n",pc,op,lba,count,pnsi_sequence,response[5]);
    arm.reg[0]=0;
    const uint32_t target=arm.reg[14];
    arm.reg[15]=target&~1u;
    arm.cpsr_low28=(arm.cpsr_low28&~0x20u)|((target&1u)?0x20u:0u);
    ++steps;
    return true;
}

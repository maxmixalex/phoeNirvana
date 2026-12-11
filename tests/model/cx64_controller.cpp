/* Host component test of actual derived driver; never boots/interprets a CPU.
 * One anonymous raw block is a synthetic fixture, never a NAND file. */
#include <vector>
#include <string>
#include <cassert>
#include PN_CX_FLASH_SOURCE

arm_state arm;
extern "C" void warn(const char *, ...) {}
extern "C" __attribute__((noreturn)) void error(const char *, ...) { _exit(110); }
extern "C" uint8_t bad_read_byte(uint32_t) { _exit(111); }
extern "C" uint32_t bad_read_word(uint32_t) { _exit(111); }
extern "C" void bad_write_byte(uint32_t,uint8_t) { _exit(112); }
extern "C" void bad_write_word(uint32_t,uint32_t) { _exit(112); }
extern "C" void gui_status_printf(const char *, ...) {}

static std::vector<uint8_t> serialized;
extern "C" bool snapshot_write(emu_snapshot *,const void *data,int n) {
    const uint8_t *p=static_cast<const uint8_t *>(data);
    serialized.insert(serialized.end(),p,p+n);return true;
}

int main(int argc,char **argv) {
    assert(argc==2);
    std::vector<uint8_t> block(0x21000,0xff);
    nand_data=block.data();
    memset(&nand,0,sizeof nand);nand.metrics=chips[1];nand.state=0xff;
    nand.nand_writable=true;nand_controller_known=true;nand_cx_address_remaining=0;
    const std::string mode=argv[1];
    if(mode=="unknown-read") { nand_controller_known=false; nand_cx_read_word(0x81080000); return 1; }
    if(mode=="unknown-address") { nand_controller_known=false; nand_write_address_byte(1); return 1; }
    if(mode=="unknown-command") { nand_controller_known=false; nand_write_command_byte(0x80); return 1; }
    if(mode=="explicit-command-reset") {
        nand_controller_known=false;nand_cx_address_remaining=3;nand.nand_buffer_pos=16;
        nand_write_command_byte(0xff);
        assert(nand_controller_known && !nand_cx_address_remaining && !nand.nand_buffer_pos);
        assert(nand.state==0xff && !nand.nand_row && !nand.nand_col);
    } else if(mode=="roundtrip-fifth-address") {
        nand_cx_write_word(0x81a00000,0x12340102);
        assert(nand_cx_address_remaining==1 && nand.nand_col==0x102 && nand.nand_row==0x1234);
        emu_snapshot state={};state.nand_state_version=1;
        assert(flash_suspend(&state));
        assert(serialized.size()==sizeof nand+16);
        nand_state saved;memcpy(&saved,serialized.data(),sizeof saved);
        uint32_t extension[4];memcpy(extension,serialized.data()+sizeof saved,16);
        memset(&nand,0,sizeof nand);nand_cx_address_remaining=0;
        assert(pn_cx64_controller_unpack(extension,&nand_cx_address_remaining));
        memcpy(&nand,&saved,sizeof nand);
        nand_cx_write_word(0x81000180,0);
        assert(!nand_cx_address_remaining && nand.nand_addr_state==5);
        assert(nand.nand_col==0x102 && nand.nand_row==0x1234);
    } else if(mode=="suspend-unknown-rejected") {
        emu_snapshot state={};state.nand_state_version=1;nand_controller_known=false;
        assert(!flash_suspend(&state) && serialized.empty());
        nand_controller_known=true;state.nand_state_version=0;
        assert(!flash_suspend(&state) && serialized.empty());
    } else if(mode=="mutation-audit") {
        nand_write_command_byte(0x80);
        for(unsigned i=0;i<5;++i)nand_write_address_byte(0);
        nand_cx_write_word(0x81280000,0x12345678);
        nand_write_command_byte(0x10);
        assert(block[0]==0x78 && block[3]==0x12 && nand.nand_block_modified[0]);
        nand_write_command_byte(0x60);
        for(unsigned i=0;i<3;++i)nand_write_address_byte(0);
        nand_write_command_byte(0xd0);
        for(uint8_t b:block)assert(b==0xff);
        assert(!flash_save_changes());
    } else if(mode=="tag-and-extension-negatives") {
        auto tag=pn_cx64_identity();assert(pn_cx64_check_tag(PN_CX64_SNAPSHOT_VERSION,&tag));
        for(unsigned i=0;i<8;++i) { tag.words[i]^=1;assert(!pn_cx64_check_tag(PN_CX64_SNAPSHOT_VERSION,&tag));tag.words[i]^=1; }
        for(uint32_t version:{3u,0x504e0005u,0x504e0105u,0x504e0106u})assert(!pn_cx64_check_tag(version,&tag));
        assert(pn_cx64_tuple(0x100,5,64u<<20,0));
        assert(!pn_cx64_tuple(0x110,5,32u<<20,3));
        assert(!pn_cx64_tuple(0x100,0x85,64u<<20,0));
        uint32_t words[4];unsigned value=99;
        for(unsigned i=0;i<4;++i) { assert(pn_cx64_controller_pack(words,1,i));assert(pn_cx64_controller_unpack(words,&value)&&value==i); }
        assert(!pn_cx64_controller_pack(words,0,0));assert(!pn_cx64_controller_pack(words,1,4));
        for(unsigned i=0;i<4;++i) { pn_cx64_controller_pack(words,1,0);words[i]=0xffffffff;value=99;assert(!pn_cx64_controller_unpack(words,&value)&&value==99); }
    } else return 3;
    // atexit audit runs while the synthetic backing block remains alive.
    pn_audit_finish();nand_data=nullptr;
    return 0;
}

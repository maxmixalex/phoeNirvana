// Compiles the exact patched flash.cpp into a standalone executable; no NAND mock.
#include <vector>
#include <stdexcept>
#include <cstdarg>
#include <cassert>
#include <cstdio>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "core-usb-pmu-pl022-v2/flash.cpp"

arm_state arm;
std::string path_boot1, path_flash;
bool exiting,debug_on_start,debug_on_warn,print_on_warn,turbo_mode,do_translate;
BootOrder boot_order;
unsigned int product=0x110,features=5,asic_user_flags=3;
int log_enabled[MAX_LOG];
static size_t unmap_size;
extern "C" {
void *os_map_cow(const char *p,size_t n){int f=open(p,O_RDONLY);if(f<0)return nullptr;void *a=mmap(nullptr,n,PROT_READ|PROT_WRITE,MAP_PRIVATE,f,0);close(f);return a==MAP_FAILED?nullptr:a;}
void os_unmap_cow(void *p,size_t n){unmap_size=n;assert(munmap(p,n)==0);}
FILE *fopen_utf8(const char *p,const char *m){return fopen(p,m);}
void gui_perror(const char*){}
void emuprintf(const char*,...){}
void gui_status_printf(const char*,...){}
void warn(const char*,...){}
void error(const char *fmt,...){throw std::runtime_error(fmt);}
void logprintf(int,const char*,...){}
void bad_write_word(uint32_t,uint32_t){throw std::runtime_error("bad MMIO");}
}
struct Stream {std::vector<uint8_t> bytes;size_t pos=0;int calls=0,fail=0;};
extern "C" bool snapshot_write(emu_snapshot*s,const void*p,int n){auto &x=*static_cast<Stream*>(s->stream_handle);if(++x.calls==x.fail)return false;x.bytes.insert(x.bytes.end(),(const uint8_t*)p,(const uint8_t*)p+n);return true;}
extern "C" bool snapshot_read(const emu_snapshot*s,void*p,int n){auto &x=*static_cast<Stream*>(s->stream_handle);if(x.pos+n>x.bytes.size())return false;memcpy(p,x.bytes.data()+x.pos,n);x.pos+=n;return true;}
extern "C" int __real_fseek(FILE*,long,int);
extern "C" size_t __real_fwrite(const void*,size_t,size_t,FILE*);
extern "C" int __real_fflush(FILE*);
extern "C" int __real_fsync(int);
static int failure,seek_calls,write_calls,flush_calls,sync_calls;
extern "C" int __wrap_fseek(FILE*f,long p,int w){if(f==flash_file&&++seek_calls==1&&failure==1){errno=EIO;return -1;}return __real_fseek(f,p,w);}
extern "C" size_t __wrap_fwrite(const void*p,size_t s,size_t n,FILE*f){if(f==flash_file&&++write_calls==2&&failure==2){__real_fwrite(p,s/2,n,f);errno=EIO;return 0;}return __real_fwrite(p,s,n,f);}
extern "C" int __wrap_fflush(FILE*f){if(f==flash_file){++flush_calls;if(failure==3){__real_fflush(f);errno=EIO;return EOF;}}return __real_fflush(f);}
extern "C" int __wrap_fsync(int f){++sync_calls;if(failure==4){errno=EIO;return -1;}return __real_fsync(f);}
static void reset_counts(){seek_calls=write_calls=flush_calls=sync_calls=0;}
static void pending(){nand_cx_write_word(0x81000000|(5u<<21)|(1u<<20)|(0x30u<<11),0xffc00000);assert(nand_cx_address_remaining==1);}
static void program(){nand_cx_write_word(0x81000000|(4u<<21)|(0x80u<<3),0x00800000);nand_cx_write_word(0x81000000|(1u<<21)|(1u<<19)|(1u<<20)|(0x10u<<11),0);}
static emu_snapshot snap(Stream &s,const char *path,unsigned version){emu_snapshot a={};a.stream_handle=&s;a.nand_state_version=version;strncpy(a.header.path_flash,path,sizeof a.header.path_flash-1);return a;}
int main(int argc,char**argv){
 if(argc==2 && std::string(argv[1])=="readonly-probe") {
  unsetenv("PN_NAND_READONLY");assert(pn_audit_readonly());
  setenv("PN_NAND_READONLY","0",1);assert(pn_audit_readonly());
  setenv("PN_NAND_READONLY","1",1);assert(pn_audit_readonly());
  puts("PASS normal model compile cannot enable input writeback by environment");return 0;
 }
 if(argc==3) {unsetenv("PN_NAND_DELTA");setenv("PN_NAND_AUDIT",argv[1],1);setenv("PN_NAND_AUDIT_MAX_SITES","2",1);arm.reg[15]=0x1004;pn_audit_cp15(0xee070f9a,0);pn_audit_cp15(0xee070f9a,1);pn_audit_cp15(0xee070f9a,1);pn_audit_cp15(0xee070f9a,2);return 99;}
 assert(argc==2);unsetenv("PN_NAND_READONLY");unsetenv("PN_NAND_AUDIT");unsetenv("PN_NAND_DELTA");
 const char *path=argv[1];int fd=open(path,O_RDWR|O_CREAT|O_EXCL,0600);assert(fd>=0);assert(ftruncate(fd,132*1024*1024)==0);close(fd);
 assert(flash_open(path));nand_phx_reset();pending();Stream st;auto sn=snap(st,path,1);assert(flash_suspend(&sn));program();assert(nand.nand_row==0xffc0);
 st.pos=0;assert(flash_resume(&sn));assert(nand_cx_address_remaining==1);program();assert(nand.nand_row==0xffc0);
 puts("PASS in-flight continuous/resume equivalence through actual decoder");
 Stream corrupt=st;corrupt.pos=0;corrupt.bytes[sizeof(nand)+8]=4;auto cs=snap(corrupt,path,1);assert(!flash_resume(&cs));assert(!nand_controller_known);assert(nand.metrics.num_pages==65536);
 corrupt=st;corrupt.pos=0;corrupt.bytes.resize(sizeof(nand)+8);auto ts=snap(corrupt,path,1);assert(!flash_resume(&ts));assert(!nand_controller_known);
 corrupt=st;corrupt.pos=0;corrupt.bytes[8]=0xff;auto gs=snap(corrupt,path,1);assert(!flash_resume(&gs));assert(nand.metrics.num_pages==65536);assert(!nand_controller_known);
 st.pos=0;assert(flash_resume(&sn));nand_write_command_byte(0xff);
 puts("PASS malformed/truncated extension and corrupt geometry fail closed without changing mapping bounds");
 pending();nand_write_command_byte(0xff);assert(nand_cx_address_remaining==0);program();assert(nand.nand_row==0x80);
 pending();nand_phx_reset();assert(nand_cx_address_remaining==0);program();assert(nand.nand_row==0x80);
 puts("PASS chip and controller reset clear address remainder");
 nand_write_command_byte(0x60);nand_write_address_byte(0);nand_write_address_byte(0);nand_write_command_byte(0xd0);
 nand_write_command_byte(0x80);for(int i=0;i<4;i++)nand_write_address_byte(0);nand_write_data_byte(0xa5);
 Stream staged;auto ss=snap(staged,path,1);assert(flash_suspend(&ss));nand_write_command_byte(0xff);assert(flash_resume(&ss));nand_write_command_byte(0x10);
 nand_write_command_byte(0x00);for(int i=0;i<4;i++)nand_write_address_byte(0);assert(nand_read_data_byte()==0xa5);
 puts("PASS staged page-program buffer and command phase survive versioned snapshot");
 // Legacy has the historical nand_state+dirty blocks layout, with no extension.
 Stream legacy;legacy.bytes=st.bytes;legacy.bytes.erase(legacy.bytes.begin()+sizeof(nand),legacy.bytes.begin()+sizeof(nand)+16);
 auto old=snap(legacy,path,0);assert(flash_resume(&old));assert(!nand_controller_known);Stream refuse;auto rs=snap(refuse,path,1);assert(!flash_suspend(&rs));fflush(stdout);pid_t child=fork();assert(child>=0);if(child==0){nand_read_data_byte();_exit(99);}int status=0;assert(waitpid(child,&status,0)==child);assert(WIFEXITED(status)&&WEXITSTATUS(status)==95);
 nand_write_command_byte(0xff);assert(nand_controller_known);program();assert(nand.nand_row==0x80);
 puts("PASS legacy snapshot observation allowed but unknown NAND state fails closed until reset");
 nand.nand_block_modified[0]=true;Stream failed;failed.fail=3;auto fs=snap(failed,path,1);assert(!flash_suspend(&fs));
 puts("PASS dirty-block snapshot write failure propagates false");
 for(int mode=1;mode<=4;mode++){
  memset(nand.nand_block_modified,0,sizeof nand.nand_block_modified);nand.nand_block_modified[0]=nand.nand_block_modified[1]=true;
  nand_data[0]=uint8_t(40+mode);nand_data[0x21000]=uint8_t(50+mode);failure=mode;reset_counts();assert(!flash_save_changes());assert(nand.nand_block_modified[0]&&nand.nand_block_modified[1]);
  failure=0;reset_counts();assert(flash_save_changes());assert(!nand.nand_block_modified[0]&&!nand.nand_block_modified[1]);assert(seek_calls==2&&write_calls==2&&flush_calls==1&&sync_calls==1);
 }
 puts("PASS seek, partial-write, flush, fsync failures retain ALL dirty flags; explicit retries succeed");
 flash_close();assert(unmap_size==132u*1024*1024);assert(flash_open(path));assert(nand_data[0]==44&&nand_data[0x21000]==54);flash_close();assert(unmap_size==132u*1024*1024);
 puts("PASS durable retry readback and exact132MiB unmap");unlink(path);
 std::string small=std::string(path)+".small";fd=open(small.c_str(),O_RDWR|O_CREAT|O_EXCL,0600);assert(fd>=0);assert(ftruncate(fd,33*1024*1024)==0);close(fd);assert(nand_initialize(false,small.c_str()));nand_deinitialize();assert(unmap_size==33u*1024*1024);unlink(small.c_str());puts("PASS exact33MiB unmap");return 0;
}

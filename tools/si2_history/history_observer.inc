// Host observation only; no guest register, memory, device, or scheduler writes.
#include <openssl/sha.h>
extern "C" int pn_history_address_remaining();
struct HistoryCall { unsigned id; uint32_t pc,lr,sp,args[4]; const char *name; };
struct HistoryCount { uint32_t pc; uint64_t entries,returns; const char *name; };
static std::vector<HistoryCall> history_pending;
static std::vector<HistoryCount> history_counts;
static unsigned char history_return_bits[0x100000];
static unsigned history_next_id;
static bool history_started;
static FILE *history_file;
static bool history_enabled;
static const unsigned HISTORY_SAMPLE_LIMIT=256;
static const unsigned char *history_ptr(uint32_t va,unsigned n) {
 uint32_t pa=(arm.control&1)?mmu_translate(va,false,nullptr,nullptr):va;
 return pa==0xffffffff?nullptr:(const unsigned char*)phys_mem_ptr(pa,n);
}
static void history_string(uint32_t va) {
 fputc('"',history_file);
 for(unsigned j=0;j<240;j++){
  auto p=history_ptr(va+j,1);if(!p||!*p)break;unsigned c=*p;
  if(c<32||c>126)break;
  if(c=='"'||c=='\\')fputc('\\',history_file);fputc(c,history_file);
 }
 fputc('"',history_file);
}
static void history_buffer_digest(uint32_t va,unsigned n) {
 SHA256_CTX ctx;SHA256_Init(&ctx);bool valid=true;
 for(unsigned j=0;j<n;){unsigned k=std::min(4096u-((va+j)&4095),n-j);auto p=history_ptr(va+j,k);if(!p){valid=false;break;}SHA256_Update(&ctx,p,k);j+=k;}
 if(!valid){fputs("null",history_file);return;}
 unsigned char h[32];SHA256_Final(h,&ctx);fputc('"',history_file);for(unsigned i=0;i<32;i++)fprintf(history_file,"%02x",h[i]);fputc('"',history_file);
}
static void history_init() {
 const char *p=getenv("PN_HISTORY_TRACE");history_enabled=p;
 if(!p)return;history_file=fopen(p,"wx");if(!history_file)exit(98);setvbuf(history_file,nullptr,_IOLBF,0);
}
static void history_observe(uint32_t pc) {
 if(!history_enabled)return;
 if(!history_started){
  if(pc!=0x10000000)return;history_started=true;
  fprintf(history_file,"{\"kind\":\"runtime-entry\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"pc\":%u,\"address_remainder\":%d,\"control\":%u,\"cpsr\":%u,\"registers\":[",steps,guest_now_ns(),pc,pn_history_address_remaining(),arm.control,get_cpsr());
  for(unsigned i=0;i<16;i++)fprintf(history_file,"%s%u",i?",":"",arm.reg[i]);fputs("]}\n",history_file);
 }
 unsigned index=(pc-0x10000000)>>2;
 if(pc>=0x10000000&&pc<0x12000000&&(history_return_bits[index>>3]&(1u<<(index&7)))){
  for(size_t i=history_pending.size();i-->0;){auto c=history_pending[i];if(pc!=c.lr||arm.reg[13]!=c.sp)continue;
   fprintf(history_file,"{\"kind\":\"return\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"id\":%u,\"name\":\"%s\",\"entry\":%u,\"pc\":%u,\"r0\":%u",steps,guest_now_ns(),c.id,c.name,c.pc,pc,arm.reg[0]);
   if(c.pc==0x10a0db44&&arm.reg[0]==1&&c.args[2]&&c.args[2]<=0x100000){fprintf(history_file,",\"requested_buffer_bytes\":%u,\"buffer_sha256\":",c.args[2]);history_buffer_digest(c.args[1],c.args[2]);}
   fputs("}\n",history_file);
   for(auto &x:history_counts)if(x.pc==c.pc)++x.returns;
   history_pending.erase(history_pending.begin()+i);
  }
 }
 const char *name=nullptr;
 switch(pc){
 case 0x10495664:name="FS_startup";break;case 0x10499c18:name="VFS_init";break;
 case 0x104be29c:name="FFX_lower_create";break;case 0x104c0568:name="NTM_create";break;case 0x104c427c:name="BBM_create";break;case 0x104c5128:name="BBM_mount";break;
 case 0x104b3fd4:name="FIM_create";break;case 0x104b5768:name="FML_create";break;case 0x104ad434:name="VBF_mount";break;
 case 0x104ca93c:name="REL_init";break;case 0x104caa24:name="REL_mount";break;case 0x1049a088:name="generic_mount";break;
 case 0x10082408:name="ZIPFS_register";break;case 0x1007d244:name="ZIPFS_mount";break;
 case 0x10a0db10:name="I_initialize";break;case 0x10a0db44:name="I_resource_get";break;
 case 0x104baf1c:name="FFX_worker_create";break;case 0x104bb420:name="FFX_worker";break;case 0x104accd0:name="VBF_compaction";break;
 case 0x104c09e8:name="NTM_page_program";break;case 0x104c12c8:name="NTM_block_erase";break;
 case 0x104c6a14:name="BBM_format_entry";break;case 0x104bb550:name="FFX_format_entry";break;case 0x104cad58:name="REL_format_entry";break;
 case 0x104945f0:name="VFS_stat";break;
 default:return;
 }
 HistoryCount *counter=nullptr;for(auto &x:history_counts)if(x.pc==pc){counter=&x;break;}
 if(!counter){history_counts.push_back({pc,0,0,name});counter=&history_counts.back();}
 if(++counter->entries>HISTORY_SAMPLE_LIMIT)return;
 HistoryCall c={++history_next_id,pc,arm.reg[14]&~1u,arm.reg[13],{arm.reg[0],arm.reg[1],arm.reg[2],arm.reg[3]},name};
 fprintf(history_file,"{\"kind\":\"call\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"id\":%u,\"name\":\"%s\",\"pc\":%u,\"lr\":%u,\"sp\":%u,\"hit\":%" PRIu64 ",\"args\":[%u,%u,%u,%u],\"strings\":[",steps,guest_now_ns(),c.id,c.name,c.pc,c.lr,c.sp,counter->entries,c.args[0],c.args[1],c.args[2],c.args[3]);
 for(unsigned i=0;i<4;i++){if(i)fputc(',',history_file);history_string(c.args[i]);}fputs("]}\n",history_file);
 if(c.lr>=0x10000000&&c.lr<0x12000000){
  if(history_pending.size()>=4096){fputs("{\"kind\":\"observer-capacity-stop\"}\n",history_file);exit(98);}
  unsigned j=(c.lr-0x10000000)>>2;history_return_bits[j>>3]|=1u<<(j&7);history_pending.push_back(c);
 }
}
static void history_finish() {
 if(!history_enabled)return;
 fprintf(history_file,"{\"kind\":\"history-summary\",\"address_remainder\":%d,\"sample_limit_per_entry\":%u,\"counts\":[",pn_history_address_remaining(),HISTORY_SAMPLE_LIMIT);
 for(size_t i=0;i<history_counts.size();i++){auto c=history_counts[i];fprintf(history_file,"%s{\"pc\":%u,\"name\":\"%s\",\"entries\":%" PRIu64 ",\"sampled_returns\":%" PRIu64 "}",i?",":"",c.pc,c.name,c.entries,c.returns);}
 fputs("],\"pending_ids\":[",history_file);for(size_t i=0;i<history_pending.size();i++)fprintf(history_file,"%s%u",i?",":"",history_pending[i].id);fputs("]}\n",history_file);fclose(history_file);history_file=nullptr;
}

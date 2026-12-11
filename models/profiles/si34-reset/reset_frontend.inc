/* Explicit reset experiments. Observation writes never invoke guest MMIO.
 * Enabled only by PN_SI34_PHASE_DIR; no-event profile preserves semantics.
 */
#include <signal.h>
#include <limits>
extern "C" bool pn_si34_export_nand(const char *);
extern "C" void pn_si34_controller_json(FILE *);
static bool pnr_enabled=false, pnr_fired=false, pnr_pending=false, pnr_recording=false;
static const char *pnr_kind="none", *pnr_trigger="none", *pnr_directory=nullptr;
static uint64_t pnr_value=0, pnr_occurrence=1, pnr_pc_hits=0, pnr_mutations=0;
static unsigned pnr_phase=0;
static void pnr_fail(const char *message) {
    fprintf(stderr,"SI34 observation failed: %s\n",message);_exit(96);
}
static uint64_t pnr_number(const char *s, const char *name) {
    if (!s || !*s || *s=='-') pnr_fail(name);
    char *end=nullptr;errno=0;unsigned long long n=strtoull(s,&end,0);
    if(errno || !end || *end)pnr_fail(name);
    return n;
}
static void pnr_capture(const char *label, bool inside_mmio) {
    if(!pnr_enabled || pnr_recording)return;
    pnr_recording=true;
    char stem[96];snprintf(stem,sizeof stem,"phase-%03u-%s",pnr_phase++,label);
    std::string prefix=std::string(pnr_directory)+"/"+stem;
    std::string raw=prefix+".nand.raw", snapshot=prefix+".snp", metadata=prefix+".json";
    if(access(raw.c_str(),F_OK)==0 || access(snapshot.c_str(),F_OK)==0 || access(metadata.c_str(),F_OK)==0)
        pnr_fail("phase already exists");
    /* Full raw main+OOB copy; does not clear dirty flags or replace flash_file. */
    if(!pn_si34_export_nand(raw.c_str()))pnr_fail("NAND export");
    if(!emu_suspend(snapshot.c_str()))pnr_fail("snapshot export");
    int sf=open(snapshot.c_str(),O_RDONLY);
    if(sf<0 || fsync(sf)!=0)pnr_fail("snapshot fsync");
    close(sf);
    FILE *f=fopen(metadata.c_str(),"wx");if(!f)pnr_fail("metadata create");
    uint64_t now=pn_phase_known()?guest_now_ns():0;
    fprintf(f,"{\"schema\":\"si34-reset-phase/1\",\"phase\":\"%s\",\"action\":\"%s\",\"trigger\":\"%s\","
        "\"trigger_value\":%" PRIu64 ",\"event_fired\":%s,\"inside_device_handler\":%s,"
        "\"snapshot_resume_eligible\":%s,\"instructions\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ","
        "\"nand_mutation_ordinal\":%" PRIu64 ",\"pc\":%u,\"cpsr\":%u,\"control\":%u,\"ttbr\":%u,\"domain\":%u,"
        "\"machine_resets\":%" PRIu64 ",\"scheduler_resets\":%" PRIu64 ",\"raw_file\":\"%s.nand.raw\",\"snapshot_file\":\"%s.snp\","
        "\"raw_bytes\":%" PRIu64 ",\"registers\":[",
        label,pnr_kind,pnr_trigger,pnr_value,pnr_fired?"true":"false",inside_mmio?"true":"false",
        inside_mmio?"false":"true",steps,now,pnr_mutations,arm.reg[15],get_cpsr(),arm.control,
        arm.translation_table_base,arm.domain_access_control,machine_resets,scheduler_resets,stem,stem,
        uint64_t(nand.metrics.page_size)*nand.metrics.num_pages);
    for(unsigned i=0;i<16;++i)fprintf(f,"%s%u",i?",":"",arm.reg[i]);
    fputs("],\"nand_controller\":",f);pn_si34_controller_json(f);
    fputs(",\"persistent_model_boundary\":\"completed atomic program/erase commands\","
        "\"physical_power_loss_equivalence\":false,\"torn_electrical_programming_modeled\":false}\n",f);
    bool ok=!ferror(f)&&fflush(f)==0&&fsync(fileno(f))==0;
    if(fclose(f)!=0)ok=false;if(!ok)pnr_fail("metadata publish");
    if(trace_file){fprintf(trace_file,"{\"kind\":\"si34-phase\",\"phase\":\"%s\",\"step\":%" PRIu64 ",\"inside_device_handler\":%s}\n",
        label,steps,inside_mmio?"true":"false");fflush(trace_file);}
    pnr_recording=false;
}
static bool pnr_cut_kind() {
    return !strcmp(pnr_kind,"process-cut") || !strcmp(pnr_kind,"power-cycle-model");
}
/* Returns true only when the pending instruction must be discarded. */
static bool pnr_apply(bool inside_mmio) {
    if(pnr_fired || !pnr_enabled)return false;
    pnr_fired=true;
    pnr_capture("before-event",inside_mmio);
    if(pnr_cut_kind()){
        if(trace_file)fflush(trace_file);
        if(!strcmp(pnr_kind,"process-cut")){
            kill(getpid(),SIGKILL);
            _exit(137); /* unreachable if the actual SIGKILL is delivered */
        }
        /* Explicit persistence boundary. Host _exit bypasses atexit; a separate
         * cold segment starts Boot1 with only the captured committed media. */
        _exit(86);
    }
    if(inside_mmio)pnr_fail("CPU reset requested inside running device handler");
    if(!strcmp(pnr_kind,"cpu-only")){
        cpu_reset();pnr_capture("after-cpu-only",false);return true;
    }
    if(!strcmp(pnr_kind,"controller-only")){
        nand_phx_reset();pnr_capture("after-controller-only",false);return false;
    }
    if(!strcmp(pnr_kind,"whole-model")){
        cpu_events|=EVENT_RESET;return true;
    }
    if(!strcmp(pnr_kind,"continue")){
        pnr_capture("continued-without-reset",false);return false;
    }
    pnr_fail("unknown event");return true;
}
static void pnr_initialize() {
    pnr_directory=getenv("PN_SI34_PHASE_DIR");if(!pnr_directory)return;
    pnr_enabled=true;
    if(const char *v=getenv("PN_SI34_ACTION"))pnr_kind=v;
    if(const char *v=getenv("PN_SI34_TRIGGER"))pnr_trigger=v;
    if(strcmp(pnr_kind,"none") && strcmp(pnr_kind,"continue") && strcmp(pnr_kind,"cpu-only") &&
       strcmp(pnr_kind,"controller-only") && strcmp(pnr_kind,"whole-model") &&
       strcmp(pnr_kind,"process-cut") && strcmp(pnr_kind,"power-cycle-model"))pnr_fail("invalid action");
    if(strcmp(pnr_trigger,"none") && strcmp(pnr_trigger,"step") && strcmp(pnr_trigger,"time-us") &&
       strcmp(pnr_trigger,"pc") && strcmp(pnr_trigger,"nand-before") && strcmp(pnr_trigger,"nand-after"))pnr_fail("invalid trigger");
    if(strcmp(pnr_trigger,"none"))pnr_value=pnr_number(getenv("PN_SI34_TRIGGER_VALUE"),"trigger value");
    if(const char *v=getenv("PN_SI34_OCCURRENCE"))pnr_occurrence=pnr_number(v,"occurrence");
    if(!pnr_occurrence)pnr_fail("zero occurrence");
    if(!strcmp(pnr_trigger,"time-us") && pnr_value>UINT64_MAX/1000)pnr_fail("time overflow");
    if(!strcmp(pnr_trigger,"pc") && pnr_value>UINT32_MAX)pnr_fail("pc overflow");
    if(!strcmp(pnr_trigger,"nand-before") && !pnr_cut_kind())pnr_fail("before-commit allows cut actions only");
    if((!strcmp(pnr_trigger,"nand-before") || !strcmp(pnr_trigger,"nand-after")) && !pnr_value)pnr_fail("zero mutation ordinal");
    pnr_capture("initial",false);
}
static bool pnr_before(uint32_t pc) {
    if(!pnr_enabled || pnr_fired)return false;
    bool due=pnr_pending;
    if(!strcmp(pnr_trigger,"step"))due=steps>=pnr_value;
    else if(!strcmp(pnr_trigger,"time-us"))due=guest_now_ns()>=pnr_value*1000;
    else if(!strcmp(pnr_trigger,"pc") && pc==pnr_value)due=++pnr_pc_hits==pnr_occurrence;
    if(due)return pnr_apply(false);
    return false;
}
extern "C" void pn_si34_mutation_edge(bool after) {
    if(!pnr_enabled || !observing || pnr_recording)return;
    if(!after)++pnr_mutations;
    if(pnr_fired || pnr_mutations!=pnr_value)return;
    if((after && strcmp(pnr_trigger,"nand-after")) || (!after && strcmp(pnr_trigger,"nand-before")))return;
    if(pnr_cut_kind()){pnr_apply(true);return;}
    /* Safe CPU boundary: do not reset CPU while a C MMIO handler is active. */
    pnr_pending=true;
}
extern "C" void pn_si34_machine_reset_begin() {
    if(pnr_enabled && observing)pnr_capture("whole-model-reset-entry",false);
}
extern "C" void pn_si34_machine_reset_end() {
    if(pnr_enabled && observing)pnr_capture("whole-model-reset-return",false);
}
static void pnr_finish() {
    if(pnr_enabled)pnr_capture("final",false);
}


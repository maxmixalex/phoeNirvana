/* Parsed before any input file is opened or guest memory allocated. */
#include <limits.h>
static bool pn_cx64_fresh_output(const std::string &path) {
    if(path.empty() || path[0]!='/') return false;
    const auto slash=path.rfind('/');
    const auto name=path.substr(slash+1);
    if(name.empty() || name=="." || name=="..") return false;
    const auto parent=slash?path.substr(0,slash):"/";
    char canonical[PATH_MAX];
    if(!realpath(parent.c_str(),canonical)) return false;
    const std::string prefix=strcmp(canonical,"/")?std::string(canonical)+"/":"/";
    struct stat state;
    return prefix+name==path && lstat(path.c_str(),&state)!=0 && errno==ENOENT;
}
static bool pn_cx64_arguments(int argc, char **argv) {
    if(argc==2 && !strcmp(argv[1],"--help")) return true;
    struct Option { const char *name; unsigned values; bool repeated; };
    static const Option options[] = {
        {"--model",1,false},{"--cx-mode",1,false},{"--boot1",1,false},
        {"--flash",1,false},{"--entry",1,false},{"--snapshot-in",1,false},
        {"--snapshot-out",1,false},{"--max-instructions",1,false},
        {"--max-guest-us",1,false},{"--max-wall-seconds",1,false},
        {"--stop-on-bad",0,false},{"--stop-on-fault",0,false},
        {"--trace",1,false},{"--summary",1,false},{"--frame",1,false},
        {"--trace-limit",1,false},{"--io-trace-limit",1,false},
        {"--no-instruction-tail",0,false},{"--usb-protocol",1,false},
        {"--usb-after-us",1,false},{"--stop-after-usb",0,false},
        {"--send-file",2,false},{"--get-file",2,false},
        {"--key-at-us",4,true},{"--touch-at-us",5,true},
        {"--frame-at-us",1,true},{"--frame-dir",1,false},
        {"--watch-pc",1,true},{"--stop-pc",1,false}
    };
    unsigned seen[sizeof options/sizeof options[0]] = {};
    for(int i=1;i<argc;++i) {
        unsigned j=0;
        for(;j<sizeof options/sizeof options[0];++j)
            if(!strcmp(argv[i],options[j].name)) break;
        if(j==sizeof options/sizeof options[0] ||
           (++seen[j]>1 && !options[j].repeated) || seen[j]>64 ||
           options[j].values>unsigned(argc-i-1)) return false;
        i+=options[j].values;
    }
    const char *required[]={"--model","--cx-mode","--snapshot-out","--max-instructions",
        "--max-guest-us","--max-wall-seconds","--stop-on-bad","--stop-on-fault",
        "--trace","--summary","--frame","--trace-limit","--io-trace-limit"};
    for(const char *name:required) {
        bool found=false;
        for(unsigned j=0;j<sizeof options/sizeof options[0];++j)
            if(!strcmp(name,options[j].name)) found=seen[j]!=0;
        if(!found) return false;
    }
    // These are the exact observer addresses of the paired restart candidate.
    // The unchanged native frontend implements counting and pre-instruction stop.
    // No load, register write, PC redirection, or guest-state option is admitted.
    const char *model=nullptr, *mode=nullptr, *stop=nullptr, *watch[5]={};
    unsigned count=0;
    bool transfer=false, input=false;
    for(int i=1;i<argc;++i) {
        unsigned j=0;
        while(strcmp(argv[i],options[j].name)) ++j; // First pass proved membership.
        const char *name=argv[i];
        if(!strcmp(name,"--model")) model=argv[i+1];
        else if(!strcmp(name,"--cx-mode")) mode=argv[i+1];
        else if(!strcmp(name,"--stop-pc")) stop=argv[i+1];
        else if(!strcmp(name,"--watch-pc")) {
            if(count==5) return false;
            watch[count++]=argv[i+1];
        }
        if(!strcmp(name,"--send-file") || !strcmp(name,"--get-file") ||
           !strcmp(name,"--usb-protocol") || !strcmp(name,"--usb-after-us") ||
           !strcmp(name,"--stop-after-usb")) transfer=true;
        if(!strcmp(name,"--key-at-us") || !strcmp(name,"--touch-at-us")) input=true;
        i+=options[j].values;
    }
    if(!count) return stop==nullptr; // Existing cold/ordinary contract unchanged.
    if(count!=5 || !model || strcmp(model,"cx") || !mode ||
       strcmp(mode,"ordinary") || transfer) return false;
    static const char *ready[5]={"304218376","304218176","304218288","304234496","304222208"};
    static const char *restart[5]={"304224808","304222240","304222460","304222692","271814772"};
    bool is_ready=true, is_restart=true;
    for(unsigned i=0;i<5;++i) {
        is_ready=is_ready && !strcmp(watch[i],ready[i]);
        is_restart=is_restart && !strcmp(watch[i],restart[i]);
    }
    return (is_ready && input && stop && !strcmp(stop,"304224808")) ||
           (is_restart && !input && stop==nullptr);
}

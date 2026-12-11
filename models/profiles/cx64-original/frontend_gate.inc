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
        {"--frame-at-us",1,true},{"--frame-dir",1,false}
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
    return true;
}

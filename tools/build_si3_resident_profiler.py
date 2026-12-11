#!/usr/bin/env python3
"""Make a separate native model with observational page-access bitmaps.

No CPU state, memory result, filesystem behavior, MMIO result, timing, or error
handling is supplied by this observer. The emitted set is observed coverage,
not complete reachable-code/error closure. The accepted model stays unchanged.
"""
from pathlib import Path
import argparse, hashlib, json, shutil, subprocess

def pin(p):
    b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def replace_once(text,old,new):
    assert text.count(old)==1,(old,text.count(old));return text.replace(old,new)

OBSERVER=r'''
/* SI34 read-only page observer. 1execute,2RAMread,4RAMwrite,8MMIOread,16MMIOwrite. */
static uint8_t pnr_observed_pages[1u<<20];
static const char *pnr_page_output;
static void pnr_observe_page(uint32_t a,uint32_t width,uint8_t flags) {
    if(!pnr_page_output)return;
    pnr_observed_pages[a>>12]|=flags;
    if(width)pnr_observed_pages[uint32_t(a+width-1)>>12]|=flags;
}
extern "C" void pn_memory_write(uint32_t a,uint32_t value,uint32_t width) {
    (void)value;pnr_observe_page(a,width,4);
}
static void pnr_write_pages(void) {
    if(!pnr_page_output)return;
    FILE *f=fopen(pnr_page_output,"wb");
    if(!f){perror(pnr_page_output);return;}
    if(fwrite(pnr_observed_pages,1,sizeof(pnr_observed_pages),f)!=sizeof(pnr_observed_pages))
        perror("page observation output");
    fclose(f);
}
'''

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();src=a.source.resolve();out=a.output.resolve();out.mkdir(exist_ok=False,parents=True)
    inputs=[]
    # One small source-only copy, no RAM snapshots, large NANDs, or build objects.
    for f in sorted(src.rglob('*')):
        if f.is_file() and (f.suffix in ('.c','.cpp','.h','.inc','.S') or f.name=='Makefile'):
            dst=out/f.relative_to(src);dst.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(f,dst);inputs.append(pin(f))
    core=out/'core-usb-pmu-pl022-v2/asmcode.c'
    s=core.read_text();s=replace_once(s,'void pn_memory_read(uint32_t, uint32_t, uint32_t);',
        'void pn_memory_read(uint32_t, uint32_t, uint32_t);\nvoid pn_memory_write(uint32_t, uint32_t, uint32_t);')
    for typ,width in [('uint8_t',1),('uint16_t',2),('uint32_t',4)]:
        old='    *('+typ+'*)entry = value;'
        s=replace_once(s,old,old+'\n    pn_memory_write(addr,value,'+str(width)+');')
    core.write_text(s)
    mainfile=out/'headless-usb-pmu-pl022-v2/main.cpp';s=mainfile.read_text()
    s=replace_once(s,'extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {',
        OBSERVER+'\nextern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {\n    pnr_observe_page(pc,width,1);')
    s=replace_once(s,'extern "C" void pn_memory_read(uint32_t address, uint32_t value, uint32_t width) {',
        'extern "C" void pn_memory_read(uint32_t address, uint32_t value, uint32_t width) {\n    pnr_observe_page(address,width,2);')
    s=replace_once(s,'extern "C" void pn_io(uint32_t addr, uint32_t value, uint32_t width, int writing) {',
        'extern "C" void pn_io(uint32_t addr, uint32_t value, uint32_t width, int writing) {\n    pnr_observe_page(addr,width,writing?16:8);')
    s=replace_once(s,'int main(int argc, char **argv) {',
        'int main(int argc, char **argv) {\n    pnr_page_output=getenv("PNR_PAGE_PROFILE");')
    s=replace_once(s,'    if (summary_path) fclose(out);','    if (summary_path) fclose(out);\n    pnr_write_pages();')
    mainfile.write_text(s)
    command=['make','-C',str(mainfile.parent),'-j2','TRANSLATION_ENABLED=FALSE']
    with (out/'build.log').open('w') as log:
        built=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=120)
    report=dict(schema='phoe-si34-observational-model/1',inputs=inputs,source=pin(Path(__file__)),
        modified=[pin(core),pin(mainfile)],command=command,returncode=built.returncode,
        CPU_state_mutations=False,page_set_is_full_closure=False)
    if built.returncode==0:report['binary']=pin(mainfile.parent/'phoe-harness')
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(returncode=built.returncode,report=str(out/'BUILD.json'))))
    assert built.returncode==0
if __name__=='__main__':main()

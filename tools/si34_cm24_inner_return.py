#!/usr/bin/env python3
"""Build the bounded native inner-teardown candidate; never enable restart."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin,checked_pin,check,sha,load_module

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116ca000,0x116cc000
IMPORTS=('pnlog_cm24_pause','pnlog_cm24_resume','pnlog_cm24_closes','pnfs_cm24_sync')

def elf_data(path):
    with Path(path).open('rb')as stream:
        elf=ELFFile(stream);check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','ARM32 LE ELF required')
        symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name}
        data=bytearray(END-START);used=bytearray(END-START);loads=[]
        for segment in elf.iter_segments():
            if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
            a,n,f=(segment[k]for k in ('p_vaddr','p_memsz','p_filesz'))
            check(START<=a<a+n<=END and 0<=f<=n and segment['p_flags']in(5,6),'inner module extent or permissions')
            off=a-START;check(not any(used[off:off+n]),'overlapping inner loads')
            used[off:off+n]=b'\1'*n;data[off:off+f]=segment.data()
            loads.append(dict(address=a,bytes=n,file_bytes=f,flags=segment['p_flags']))
        check(elf['e_entry']==symbols['pnret_cm24_inner_probe']==START and START<symbols['__pnret_inner_end']<=END,'inner entry/extent')
        return data,symbols,loads

def gateway_close(path):
    with Path(path).open('rb')as stream:
        elf=ELFFile(stream);symbol=next(s for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name=='disk_close')
        a,n=symbol['st_value'],symbol['st_size'];check(0x11538000<=a<a+n<=0x1153b000,'gateway close bounds')
        section=elf.get_section(symbol['st_shndx']);off=a-section['sh_addr'];data=section.data()[off:off+n]
        check(len(data)==n,'gateway close bytes');return dict(address=a,bytes=n,sha256=sha(data))

def load_inner(path):
    m=json.loads(Path(path).read_text())
    check(m['schema']=='si34-CM24-native-inner-build/1' and m['completed_exit']is False and
          m['physical_execution_allowed']is False,'unsupported inner module scope')
    for spec in (m['elf'],m['pages'],m['gateway_elf'],*m['sources']):checked_pin(spec)
    rm,_,rs=load_module(checked_pin(m['return_module']))
    check(rm.get('logger_pause_probe')and rm.get('inner_detach_probe'),'paired inner diagnostic menu required')
    data,symbols,loads=elf_data(m['elf']['path'])
    check(symbols==m['symbols']and loads==m['loads']and sha(data)==m['pages']['sha256'],'inner ELF differs')
    check(m['gateway_close']==gateway_close(m['gateway_elf']['path']),'gateway close binding differs')
    imports={n:rs[n]for n in IMPORTS}
    if m.get('nest_module'):
        from build_si34_nest import load_module as load_nest
        check(pin(m['nest_module']['path'])==m['nest_module'],'inner Nest pin changed')
        _,_,ns=load_nest(m['nest_module']['path']);imports['pnnest_cm24_before_return']=ns['pnnest_cm24_before_return']
    check(m['imports']==imports and all(symbols[n]==v for n,v in imports.items()),'inner imports differ')
    if 'pnret_cm24_outer_enabled' in symbols:
        check(struct.unpack_from('<I',data,symbols['pnret_cm24_outer_enabled']-START)[0]==
              int(m.get('outer_return_probe',False)),'outer variant differs')
    else:check(not m.get('outer_return_probe',False),'outer variant symbol missing')
    return m,data,symbols

def apply_inner(image,module_path,used_end,reserved_end,return_manifest):
    check(used_end<=START<END<=reserved_end and len(image)==reserved_end-BASE,'inner reservation overlap')
    check(image[START-BASE:END-BASE]==bytes([0xa7])*(END-START),'inner pages are not untouched canary')
    check(image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end),
          'inner preceding reserved gap is not untouched canary')
    m,data,s=load_inner(module_path);check(m['return_module']==pin(return_manifest),'inner/return pairing differs')
    close=m['gateway_close'];check(sha(image[close['address']-BASE:close['address']-BASE+close['bytes']])==close['sha256'],'gateway close code differs')
    image[START-BASE:END-BASE]=data
    return dict(id='native-inner-return-cm24-v1',physical_start=START,bytes=END-START,
        entry=START,manifest=pin(module_path),pages=m['pages'],symbols=s,
        outer_return_probe=m.get('outer_return_probe',False),
        preceding_canary=dict(start=used_end,end=START,value=0xa7),
        mapping='native-common-TTBR-identity',private_mapping=False,completed_exit=False)

def verify_inner(row,image,used_end,reserved_end,return_manifest):
    check(row['id']=='native-inner-return-cm24-v1'and row['physical_start']==START and row['bytes']==END-START and
          row['entry']==START and row['mapping']=='native-common-TTBR-identity'and row['private_mapping']is False and
          row['completed_exit']is False and used_end<=START<END<=reserved_end,'inner reservation differs')
    check(row['preceding_canary']==dict(start=used_end,end=START,value=0xa7) and
          image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end),'inner preceding gap differs')
    m,data,s=load_inner(checked_pin(row['manifest']))
    check(m['return_module']==pin(return_manifest)and row['pages']==m['pages']and row['symbols']==s,'inner pairing metadata differs')
    check(row.get('outer_return_probe',False)==m.get('outer_return_probe',False),'inner outer-return variant metadata differs')
    close=m['gateway_close'];check(sha(image[close['address']-BASE:close['address']-BASE+close['bytes']])==close['sha256'],'gateway close bytes differ')
    check(image[START-BASE:END-BASE]==data,'inner bytes differ')
    return END

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('return-module','gateway-elf','compiler','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--nest-module',type=Path,help='exact source-retaining Nest module before teardown')
    p.add_argument('--outer-return',action='store_true',help='require the paired outer coordinator at 0x116c3000 after successful inner detach')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);saved=out/'source';saved.mkdir()
    rm,_,rs=load_module(a.return_module);check(rm.get('logger_pause_probe')and rm.get('inner_detach_probe'),'inner menu required')
    source_paths=[ROOT/'src/lifecycle'/n for n in ('cm24_inner_return.c','cm24_inner_return.h','guest_inner_return.inc','cm24_inner_return.ld','cm24_log_pause.h','cm24_fs_sync.h')]
    source_paths += [ROOT/'src/save_service'/n for n in ('cm24_namespace.c','cm24_namespace.h','guest_namespace.inc')]
    if a.nest_module:source_paths += [ROOT/'src/nest'/n for n in ('pn_nest.h','pn_nest_native_cm24.h')]
    source_paths.append(Path(__file__));sources=[]
    headers=out/'save_service'
    headers.mkdir()
    for name in ('pn_guest_64.h','pn_guest_lifecycle64.h','pn_guest_ui64.h'):
        target=headers/name
        shutil.copyfile(ROOT/'src/save_service'/name,target)
        sources.append(pin(target))
    for source in source_paths:
        target=saved/source.name;shutil.copyfile(source,target);sources.append(pin(target))
    imports={n:rs[n]for n in IMPORTS};close=gateway_close(a.gateway_elf)
    if a.nest_module:
        from build_si34_nest import load_module as load_nest
        nm,_,ns=load_nest(a.nest_module)
        check(nm['gateway_elf']==pin(a.gateway_elf),'inner/Nest gateway differs')
        imports['pnnest_cm24_before_return']=ns['pnnest_cm24_before_return']
    elf=out/'native-inner.elf';compiler=Path(shutil.which(str(a.compiler))or a.compiler).resolve(strict=True)
    command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-pic','-fno-pie','-fno-lto','-ffunction-sections','-fdata-sections','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib','-DPNRET_FX_CLOSE='+hex(close['address']),
        '-DPNRET_OUTER_RETURN='+str(int(a.outer_return)),'-I'+str(headers),
        '-Wl,--build-id=none','-Wl,--gc-sections','-Wl,-T,'+str(saved/'cm24_inner_return.ld')]
    if a.nest_module:command+=['-DPN_NEST_RUNTIME','-I'+str(saved)]
    command += ['-Wl,--defsym='+n+'='+hex(v)for n,v in imports.items()]
    command += [str(saved/'cm24_inner_return.c'),str(saved/'cm24_namespace.c'),'-o',str(elf)]
    build=subprocess.run(command,text=True,capture_output=True);(out/'build.log').write_text(build.stdout+build.stderr);build.check_returncode()
    data,symbols,loads=elf_data(elf);pages=out/'native-inner.pages.bin';pages.write_bytes(data)
    report=dict(schema='si34-CM24-native-inner-build/1',compiler=pin(compiler),command=command,sources=sources,
        elf=pin(elf),pages=pin(pages),symbols=symbols,loads=loads,return_module=pin(a.return_module),
        imports=imports,gateway_elf=pin(a.gateway_elf),gateway_close=close,native_reserved_range=[START,END],
        outer_return_probe=a.outer_return,
        completed_exit=False,actual_inner_detach_observed=False,physical_execution_allowed=False)
    if a.nest_module:report['nest_module']=pin(a.nest_module)
    path=out/'native-inner.json';path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(manifest=pin(path),used=symbols['__pnret_inner_end']-START)))

if __name__=='__main__':main()

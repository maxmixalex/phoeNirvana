#!/usr/bin/env python3
"""Publish initial resident pages from native physical access observations.

This is an observed dependency union with conservative retained code ranges.
It does not claim complete static/indirect/error closure. Original image bytes
and final ELF PT_LOAD bytes are copied before execution; runtime snapshots are
never repackaged as clean initial service state.
"""
from pathlib import Path
import argparse,hashlib,io,json,re,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si3_resident import pin,RAW_SHA
from verify_si3_resident import CODE_RANGES,OLD_LO,OLD_HI

class PinnedResolver:
    """Resolve explicit old-prefix mappings without rewriting saved receipts.

    A mapped path never falls back to its old location. Content identity remains
    the original byte count and SHA; resolved paths are separate provenance.
    """
    def __init__(self, specifications=()):
        self.prefixes=[];self.records=[]
        for specification in specifications:
            old,separator,new=specification.partition('=')
            if not separator or not old or not new:
                raise ValueError('relocation must be OLD_ABSOLUTE_PREFIX=NEW_ABSOLUTE_PREFIX')
            old,new=Path(old),Path(new)
            if not old.is_absolute() or not new.is_absolute() or '..' in old.parts or '..' in new.parts:
                raise ValueError('relocation prefixes must be absolute without parent traversal')
            if any(previous==old for previous,_ in self.prefixes):
                raise ValueError('duplicate relocation source prefix')
            self.prefixes.append((old,new))
        for old,new in self.prefixes:
            if any(new.is_relative_to(other) and new!=old for other,_ in self.prefixes):
                raise ValueError('relocation destination must not be inside a source prefix')
        self.prefixes.sort(key=lambda pair:len(pair[0].parts),reverse=True)

    def path(self, original):
        original=Path(original)
        for old,new in self.prefixes:
            if original.is_relative_to(old):
                return new/original.relative_to(old)
        return original

    def resolve(self, expected):
        if (not isinstance(expected,dict) or not isinstance(expected.get('path'),str)
            or not Path(expected['path']).is_absolute() or '..' in Path(expected['path']).parts
            or type(expected.get('bytes')) is not int or expected['bytes']<0
            or not isinstance(expected.get('sha256'),str)
            or re.fullmatch('[0-9a-f]{64}',expected['sha256']) is None):
            raise ValueError('invalid immutable file pin')
        resolved=self.path(expected['path']).resolve(strict=True)
        actual=pin(resolved)
        if any(actual[key]!=expected[key] for key in ('bytes','sha256')):
            raise ValueError('relocated file identity differs: '+expected['path'])
        record=dict(original_pin=dict(expected),resolved_pin=actual,
                    explicitly_relocated=str(self.path(expected['path']))!=expected['path'])
        if record not in self.records:self.records.append(record)
        return resolved

def checked_profile(build, resolver):
    """Recreate an initial stock image using only the build's named patches."""
    source=resolver.resolve(build['source']);raw=source.read_bytes()
    if build['source']['sha256']!=RAW_SHA:
        raise ValueError('capsule basis uses a different original stock image')
    patched=bytearray(raw);occupied=set()
    for patch in build['patches']:
        offset=patch['address']-OLD_LO
        before,after=(bytes.fromhex(patch[key]) for key in ('before','after'))
        span=set(range(offset,offset+len(before)))
        if (not before or len(before)!=len(after) or offset<0 or
            offset+len(before)>len(raw) or occupied&span or
            raw[offset:offset+len(before)]!=before):
            raise ValueError('capsule basis contains an invalid stock patch')
        occupied.update(span);patched[offset:offset+len(after)]=after
    profile=resolver.resolve(build['profile_image'])
    if profile.read_bytes()!=patched:
        raise ValueError('initial profile differs outside the named stock patches')
    return bytes(patched)+bytes(OLD_HI-OLD_LO-len(patched)),source,profile

def checked_basis(path, build, resolver):
    """Reuse audited dependency selection, never runtime snapshot contents.

    The complete old capsule must still match its original stock image, its
    explicit patch list and its initial ELF. The new build may move the named
    patch targets but cannot silently add a stock hook to this reuse path.
    """
    from elftools.elf.elffile import ELFFile
    path=resolver.path(path).resolve(strict=True);basis=json.loads(path.read_text())
    if (basis.get('schema')!='phoe-si3-resident-capsule/2' or
        basis.get('source_sha256')!=RAW_SHA or basis.get('page_bytes')!=4096 or
        basis.get('physical_backend') is not True or basis.get('container_format')!=3 or
        basis.get('retained_code_ranges')!=[list(row) for row in CODE_RANGES]):
        raise ValueError('unsupported initial capsule basis')
    old_build_path=resolver.resolve(basis['build_receipt'])
    old=json.loads(old_build_path.read_text())
    if (old.get('schema')!='phoe-si3-resident-build/2' or
        basis['initial_profile_image']!=old['profile_image'] or
        basis['initial_elf']!=old['elf'] or basis['build_elf_sha256']!=old['elf']['sha256']):
        raise ValueError('capsule basis initial build pairing differs')
    profile,source,profile_path=checked_profile(old,resolver)
    checked_profile(build,resolver)
    def patch_identity(row):
        return {key:value for key,value in row.items() if key not in ('after','target_address')}
    if [patch_identity(row) for row in old['patches']]!=[patch_identity(row) for row in build['patches']]:
        raise ValueError('new stock hook set needs fresh dependency qualification')
    if old.get('device_regions')!=build.get('device_regions'):
        raise ValueError('capsule basis device map differs')
    observed={}
    for name in ('execute','read','write'):
        values=basis['observed_pages'][name]
        if values!=sorted(set(values)) or any(type(va) is not int or va&4095 or
                not OLD_LO<=va<OLD_HI for va in values):
            raise ValueError('invalid capsule basis dependency pages')
        observed[name]=set(values)
    devices=set(basis['observed_device_pages'])
    if any(type(va) is not int or va&4095 or not any(region['va']<=va<region['va']+region['bytes']
            for region in build['device_regions']) for va in devices):
        raise ValueError('invalid capsule basis device dependency')
    initial={};permissions={};segments=[]
    elf_path=resolver.resolve(old['elf']);elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        va,filesz,memsz=(segment[key] for key in ('p_vaddr','p_filesz','p_memsz'))
        flags=segment['p_flags'];perms=''.join(c for mask,c in ((4,'r'),(2,'w'),(1,'x')) if flags&mask)
        end=(va+memsz+4095)&~4095
        if va&4095 or filesz>memsz or perms not in ('rw','rx'):
            raise ValueError('invalid capsule basis initial ELF segment')
        data=segment.data()+bytes(end-va-filesz)
        for page in range(va,end,4096):
            if page in initial:raise ValueError('overlapping capsule basis ELF segments')
            initial[page]=data[page-va:page-va+4096];permissions[page]=perms
        segments.append(dict(va=va,file_bytes=filesz,memory_bytes=memsz,rounded_end=end,permissions=perms))
    if segments!=basis['elf_segments']:
        raise ValueError('capsule basis initial ELF layout differs')
    for va in range(0x110fc000,0x11100000,4096):
        if va in initial:raise ValueError('capsule basis stack overlaps initial ELF')
        initial[va]=bytes(4096);permissions[va]='rw'
    selected=set.union(*observed.values(),set(initial))
    for lo,hi in CODE_RANGES:selected.update(range(lo,hi,4096))
    selected.update(row['address']&~4095 for row in old['patches'])
    image=basis['image'];image_path=path.parent/image['file']
    if Path(image['file']).name!=image['file']:
        raise ValueError('capsule basis image must be a sibling file')
    blob=resolver.resolve(dict(path=str(image_path),bytes=image['bytes'],sha256=image['sha256'])).read_bytes()
    if len(blob)!=len(selected)*4096 or [row['va'] for row in basis['pages']]!=sorted(selected):
        raise ValueError('capsule basis page selection differs')
    for index,row in enumerate(basis['pages']):
        va=row['va'];offset=index*4096
        if va in initial:
            expected=initial[va];perms=permissions[va];kind='resident-code' if 'x' in perms else 'private'
        else:
            if not OLD_LO<=va<OLD_HI:raise ValueError('capsule basis contains unknown page')
            expected=profile[va-OLD_LO:va-OLD_LO+4096]
            execute=va in observed['execute'] or any(lo<=va<hi for lo,hi in CODE_RANGES)
            perms='r'+('w' if va in observed['write'] else '')+('x' if execute else '')
            kind='original-code' if execute else 'original-data'
        if (row!=dict(va=va,offset=offset,bytes=4096,permissions=perms,kind=kind,
                     sha256=hashlib.sha256(expected).hexdigest()) or blob[offset:offset+4096]!=expected):
            raise ValueError('capsule basis page is not the verified initial image')
    return observed,devices,dict(capsule=pin(path),image=pin(image_path),build=pin(old_build_path),
        initial_elf=pin(elf_path),stock_source=pin(source),initial_profile=pin(profile_path),
        inherited_profile_records=basis['profile_records'],
        inherited_logical_dependencies=basis['additional_logical_dependencies'],
        dependency_selection_reused=True,runtime_snapshot_used=False,
        initial_pages_rebuilt_from_new_ELF_and_checked_stock_patches=True)

def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True)
    p.add_argument('--profile',type=Path,action='append',default=[])
    p.add_argument('--basis-capsule',type=Path,
        help='reuse fully checked initial-capsule dependency selection; rebuild content from the new ELF and original stock image')
    p.add_argument('--logical-capsule',type=Path,action='append',default=[])
    p.add_argument('--relocate-prefix',action='append',default=[],metavar='OLD=NEW',
        help='explicit path-prefix relocation; saved receipt bytes and SHA pins remain unchanged')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();resolver=PinnedResolver(a.relocate_prefix)
    if not a.profile and not a.basis_capsule:p.error('at least one --profile or --basis-capsule is required')
    build_path=resolver.path(a.build).resolve(strict=True)
    b=json.loads(build_path.read_text());out=a.output.resolve()
    assert b['schema']=='phoe-si3-resident-build/2' and b['physical_backend'] and b['container_format']==3
    assert b['source']['sha256']==RAW_SHA and b['outer_sectors']==59008
    elf_path=resolver.resolve(b['elf']);profile_path=resolver.resolve(b['profile_image'])
    image=profile_path.read_bytes();assert len(image)<=OLD_HI-OLD_LO
    image+=bytes(OLD_HI-OLD_LO-len(image))
    observed={name:set() for name in ('execute','read','write')};devices=set();records=[]
    basis_record=None
    if a.basis_capsule:
        observed,devices,basis_record=checked_basis(a.basis_capsule,b,resolver)
    for path in a.profile:
        path=resolver.path(path).resolve(strict=True)
        r=json.loads(path.read_text());result_path=resolver.resolve(r['source_result'])
        result=json.loads(result_path.read_text())
        assert result['component_returned_nonzero'] and result['NAND_input_unchanged'] and result['NAND_audit_complete']
        assert result['source_files_unchanged_during_run']
        source_build=None
        raw_bound=any(x['sha256']==RAW_SHA for x in result['source_pins'])
        if not raw_bound:
            for source_pin in result['source_pins']:
                if Path(source_pin['path']).name!='BUILD.json':continue
                candidate=resolver.resolve(source_pin)
                previous=json.loads(candidate.read_text())
                if previous.get('schema')=='phoe-si3-resident-build/2' and previous['source']['sha256']==RAW_SHA:
                    source_build=source_pin;raw_bound=True;break
        assert raw_bound,'each observation must pin the original raw image directly or via its immutable build receipt'
        bitmap_path=resolver.resolve(r['bitmap'])
        bitmap=bitmap_path.read_bytes();assert len(bitmap)==1<<20
        assert r['pages']==[dict(va=i<<12,flags=v) for i,v in enumerate(bitmap) if v]
        for row in r['pages']:
            va,flags=row['va'],row['flags'];assert va&4095==0 and 0<flags<32
            if flags&24:devices.add(va)
            if OLD_LO<=va<OLD_HI:
                for bit,name in ((1,'execute'),(2,'read'),(4,'write')):
                    if flags&bit:observed[name].add(va)
        records.append(dict(profile=pin(path),result=pin(result_path),
            compiled_profile_source_pins=result['source_pins'],original_image_via_build=source_build,state_is_not_initial_image=True))
    legacy=[]
    for path in a.logical_capsule:
        path=resolver.path(path).resolve(strict=True)
        r=json.loads(path.read_text());assert r['schema']=='phoe-si3-resident-capsule/2' and r['source_sha256']==RAW_SHA
        for row in r['pages']:
            va=row['va']
            if OLD_LO<=va<OLD_HI:
                observed['read'].add(va)
                if 'x' in row['permissions']:observed['execute'].add(va)
                if 'w' in row['permissions']:observed['write'].add(va)
        legacy.append(pin(path))
    for va in devices:
        assert any(x['va']<=va<x['va']+x['bytes'] for x in b['device_regions']),hex(va)
    selected=set.union(*observed.values())
    for lo,hi in CODE_RANGES:selected.update(range(lo,hi,4096))
    selected.update(x['address']&~4095 for x in b['patches'])
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()));initial={};permissions={};segment_records=[]
    from si34_resident_state import allocation_layout_from_elf
    allocation_layout=allocation_layout_from_elf(elf)
    storage=None
    if 'storage_binding' in b:
        sys.path.insert(0,str(ROOT/'host'))
        from phoeplatform.storage import verify_binding,checked,config_identity
        storage=verify_binding(checked(b['storage_binding']))
        address=b['symbols']['pnr_configuration']+24
        identity=next(segment.data()[address-segment['p_vaddr']:address-segment['p_vaddr']+24]
            for segment in elf.iter_segments() if segment['p_type']=='PT_LOAD' and
            segment['p_vaddr']<=address and address+24<=segment['p_vaddr']+segment['p_filesz'])
        assert identity==config_identity(storage) and b['storage_identity']==storage['storage']
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        va,filesz,memsz=segment['p_vaddr'],segment['p_filesz'],segment['p_memsz'];assert va&4095==0
        assert filesz<=memsz
        flags=segment['p_flags'];perms=''.join(c for mask,c in ((4,'r'),(2,'w'),(1,'x')) if flags&mask)
        assert perms in ('rw','rx')
        end=(va+memsz+4095)&~4095
        data=segment.data()+bytes(end-va-filesz)
        for page in range(va,end,4096):
            initial[page]=data[page-va:page-va+4096];permissions[page]=perms;selected.add(page)
        segment_records.append(dict(va=va,file_bytes=filesz,memory_bytes=memsz,rounded_end=end,permissions=perms))
    for va in range(0x110fc000,0x11100000,4096):
        assert va not in initial;initial[va]=bytes(4096);permissions[va]='rw';selected.add(va)
    assert 0x110fb000 not in selected
    private_end=b['mapping']['data_hi'];assert private_end<=0x110fb000
    assert not any(private_end<=x<0x110fc000 for x in selected)
    rows=[];blob=bytearray()
    for va in sorted(selected):
        if va in initial:
            data=initial[va];perms=permissions[va];kind='resident-code' if 'x' in perms else 'private'
        else:
            assert OLD_LO<=va<OLD_HI,hex(va)
            data=image[va-OLD_LO:va-OLD_LO+4096]
            execute=va in observed['execute'] or any(lo<=va<hi for lo,hi in CODE_RANGES)
            write=va in observed['write']
            perms='r'+('w' if write else '')+('x' if execute else '')
            kind='original-code' if execute else 'original-data'
        assert len(data)==4096
        rows.append(dict(va=va,offset=len(blob),bytes=4096,permissions=perms,kind=kind,sha256=hashlib.sha256(data).hexdigest()))
        blob.extend(data)
    assert len(blob)<2*1024*1024,'runtime page tables also need room in explicit reservation'
    out.mkdir(parents=True,exist_ok=False);(out/'pages.bin').write_bytes(blob)
    s=b['symbols']
    barrier_address=s['pnr_physical31_barrier_kind'];barrier_value=None
    for segment in elf.iter_segments():
        if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=barrier_address<segment['p_vaddr']+segment['p_filesz']:
            import struct
            barrier_value=struct.unpack_from('<I',segment.data(),barrier_address-segment['p_vaddr'])[0]
    assert barrier_value in (1,2),'prototype requires a separately qualified bounded completion strategy'
    capsule=dict(schema='phoe-si3-resident-capsule/2',page_bytes=4096,pages=rows,
        image=dict(file='pages.bin',bytes=len(blob),sha256=hashlib.sha256(blob).hexdigest()),
        build_elf_sha256=b['elf']['sha256'],source_sha256=RAW_SHA,
        build_receipt=pin(build_path),initial_profile_image=pin(profile_path),initial_elf=pin(elf_path),
        container_format=3,outer_sectors=59008,physical_backend=True,media_backend='stock31-physical',
        transaction_protocol=1,accepted=False,
        known_acceptance_gap='Protocol1 recovery depends on the linked entry: the legacy entry can replay an older descriptor after acknowledged-descriptor corruption; independently verified strict recovery stops on an invalid descriptor. This metadata alone does not establish the active entry. Strict recovery does not detect a complete rollback to a valid old file; lower durability and ARM/physical corruption qualification remain unqualified. The mirrored draft is not merged.',
        device_regions=b['device_regions'],entry=s['pnr_service_entry'],transport=s['pnr_model_transport'],
        lower_buffer=s['pnr_lower_buffer'],configuration=s['pnr_configuration'],configuration_layout=b['configuration_layout'],
        stats=s['pnr_stats'],stack_top=0x11100000,shared=dict(lo=0x11538000,hi=0x1153c000),epoch=83,
        physical_stats=s['pnr_physical31_stats'],physical_stats_bytes=36,
        physical_barrier_kind=barrier_address,physical_barrier_value=barrier_value,
        physical_complete=s['pnr_physical31_complete'],physical_rebuild=s['pnr_physical31_rebuild'],
        physical_last_controller=s['pnr_physical31_last_controller'],physical_last_nand=s['pnr_physical31_last_nand'],
        physical_flush_stats=s.get('pnr_physical31_flush_stats'),physical_flush_stats_bytes=16 if barrier_value==2 else 0,
        physical_flush_file=s.get('pnr_physical31_flush_file'),
        physical_barrier_strategy='qualified-public-file-flush-and-completion' if barrier_value==2 else 'close-unmount-and-completion',
        heap=allocation_layout['heap'],locks=allocation_layout['locks'],
        retained_code_ranges=CODE_RANGES,observed_pages={k:sorted(v) for k,v in observed.items()},
        observed_device_pages=sorted(devices),complete_static_closure=False,
        profile_records=records,additional_logical_dependencies=legacy,elf_segments=segment_records,
        unmapped_linker_gap=dict(lo=private_end,hi=0x110fc000,guard_page=0x110fb000),
        boundary='Initial final-build bytes; measured native physical successful paths plus retained logical/code range dependencies. '
            'No complete unobserved indirect/error closure, no hardware qualification.',source=pin(Path(__file__)))
    if a.relocate_prefix:
        capsule['input_resolution']=dict(schema='immutable-receipt-relocation/1',
            prefixes=[dict(old=str(old),new=str(new)) for old,new in resolver.prefixes],
            files=resolver.records,original_receipts_rewritten=False)
    if storage:
        capsule.update(storage_binding=storage['manifest'],storage_identity=storage['storage'],
                       compiled_storage_identity_hex=identity.hex())
    if basis_record:capsule['dependency_basis']=basis_record
    (out/'capsule.json').write_text(json.dumps(capsule,indent=2)+'\n')
    print(json.dumps(dict(capsule=str(out/'capsule.json'),pages=len(rows),bytes=len(blob),complete_static_closure=False)))
if __name__=='__main__':main()

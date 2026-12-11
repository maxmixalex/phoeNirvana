"""Explicit-evidence ports of the original production revision predicates."""
import hashlib,json,struct
from pathlib import Path
from host_runtime_modules.build_si34_log_progress import load_module,apply_module,ID,BASE,START,END,SITE
LIMIT=1024*1024
OLD_IDS=['native-return-cm24-v1','native-outer-return-cm24-v1','native-python-arena-cm24-v2','native-font-pages-cm24-v1','native-inner-return-cm24-v1','native-save-publication-cm24-v1','native-boot-recovery-cm24-v1']
def check(evidence,ok,message):
 if not ok:raise ValueError(message)
def pinned(evidence,spec,limit):
 evidence.verify(spec,limit);return Path(spec['path'])
def file_pin(evidence,path):return evidence.pin(path)

def same_content(evidence, a, b):
    return all((a[k] == b[k] for k in ('bytes', 'sha256')))

def content_identity(evidence, value):
    if isinstance(value, dict):
        if set(value) == {'path', 'bytes', 'sha256'}:
            return {k: value[k] for k in ('bytes', 'sha256')}
        return {k: content_identity(evidence, v) for k, v in value.items()}
    if isinstance(value, list):
        return [content_identity(evidence, v) for v in value]
    return value

def artifact(evidence, build, name):
    rows = [x for x in build['artifacts'] if Path(x['path']).name == name]
    check(evidence, len(rows) == 1, 'unique revision artifact required: ' + name)
    return rows[0]

def runtime_delta(evidence, old, new, old_image, new_image, module_path):
    """All bytes, modules, geometry and runtime semantics, not filename policy."""
    m, page, _ = load_module(evidence, module_path)
    check(evidence, [x['id'] for x in old['native_modules']] == OLD_IDS and len(new['native_modules']) == 8 and (new['native_modules'][:7] == old['native_modules']), 'the seven original module manifests/pages/metadata must be unchanged')
    check(evidence, new['native_modules'][-1]['id'] == ID and new['native_modules'][-1]['manifest'] == file_pin(evidence, module_path), 'only the explicit log-progress module may be added')
    changed = {'command', 'sources', 'capsule', 'bound_capsule', 'elf', 'capsule_image', 'bound_capsule_image', 'model_image', 'native_modules', 'used_resident_bytes', 'tail_canary'}
    check(evidence, set(old) == set(new), 'runtime field set changed')
    check(evidence, {k: v for k, v in old.items() if k not in changed} == {k: v for k, v in new.items() if k not in changed}, 'runtime geometry/identity/layout/metadata changed')
    for key in ('elf', 'capsule_image', 'bound_capsule_image'):
        pinned(evidence, old[key], 32 * LIMIT)
        pinned(evidence, new[key], 32 * LIMIT)
        check(evidence, same_content(evidence, old[key], new[key]), 'resident/gateway content changed: ' + key)
    check(evidence, old['sectors'] == 8192 and old['sector_bytes'] == 2048 and (old['container_format'] == 3) and (old['reserved_end'] == 292536320) and (old['cpu_instances'] == 1) and (old['storage_identity']['profile'] == 'Standard') and (old['storage_identity']['format'] == 3), 'revision only supports the existing Standard8192 CM layout')
    check(evidence, len(old_image) == len(new_image) == 24100864, 'complete runtime image length differs')
    check(evidence, old['used_resident_bytes'] + old['reserved_start'] == START and old['tail_canary'] == dict(address=START, bytes=old['reserved_end'] - START, value=167), 'old image does not have the original A7 module reservation')
    check(evidence, old_image[START - BASE:END - BASE] == b'\xa7' * 4096, 'old module page is not original A7 canary')
    expected = bytearray(old_image)
    raw = evidence.read_bytes(Path(pinned(evidence, m['original'], 24 * LIMIT)))
    row = apply_module(evidence, expected, raw, module_path, START, old['reserved_end'])
    check(evidence, new['native_modules'][-1] == row, 'new module row differs from independently verified module')
    check(evidence, new['used_resident_bytes'] == END - old['reserved_start'] and new['tail_canary'] == dict(address=END, bytes=old['reserved_end'] - END, value=167), 'new module extent/canary metadata differs')
    check(evidence, bytes(expected) == new_image, 'runtime contains changes outside exact hook and module page')
    return dict(image_bytes=len(old_image), allowed_regions=[dict(address=SITE, bytes=4), dict(address=START, bytes=4096)], old_page_A7_verified=True, new_page_exact=True, all_other_bytes_equal=True, seven_native_modules_equal=True, new_module=ID, changed_bytes=sum((a != b for a, b in zip(old_image, new_image))))

def elf_binary(evidence, path, binary):
    from elftools.elf.elffile import ELFFile
    with evidence.open_read(Path(path), 'rb') as f:
        elf = ELFFile(f)
        check(evidence, elf.elfclass == 32 and elf.little_endian and (elf['e_machine'] == 'EM_ARM'), 'Launcher ELF architecture')
        sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS' and s['sh_size']]
        sections.sort(key=lambda s: s['sh_addr'])
        check(evidence, bool(sections), 'ELF has no allocated file bytes')
        start = sections[0]['sh_addr']
        end = max((s['sh_addr'] + s['sh_size'] for s in sections))
        check(evidence, end - start == len(binary) <= 128 * 1024, 'ELF binary extent differs')
        output = bytearray(end - start)
        previous = start
        for s in sections:
            lo = s['sh_addr']
            hi = lo + s['sh_size']
            check(evidence, lo >= previous, 'overlapping ELF sections')
            output[lo - start:hi - start] = s.data()
            previous = hi
        check(evidence, bytes(output) == binary, 'actual ELF code/data differs from uploaded binary')
        return dict(base=start, bytes=len(binary), allocated_sections=len(sections), all_file_bytes_equal=True)

def launcher_sources(evidence, old, new):

    def relative(build):
        auditor = next((x for x in build['sources'].values() if x['path'].endswith('/tools/si34_launcher_manifest.py')))
        root = Path(auditor['path']).parents[1]
        result = {}
        for row in build['sources'].values():
            pinned(evidence, row, 32 * LIMIT)
            name = str(Path(row['path']).relative_to(root))
            check(evidence, name not in result, 'duplicate build source')
            result[name] = content_identity(evidence, row)
        return result
    a, b = (relative(old), relative(new))
    check(evidence, set(a) == set(b), 'Launcher source set differs')
    differences = [k for k in a if a[k] != b[k]]
    check(evidence, differences == ['tools/si34_launcher_manifest.py'], 'Launcher execution sources changed beyond the explicit auditor')
    check(evidence, same_content(evidence, old['compiler'], new['compiler']) and old['compiler_version'] == new['compiler_version'], 'compiler identity changed')
    used = {'copy_bytes', 'bss_start', 'bss_end', 'static_bytes'}
    check(evidence, set(old['sram']) == set(new['sram']) and {k: v for k, v in old['sram'].items() if k not in used} == {k: v for k, v in new['sram'].items() if k not in used}, 'fixed Launcher SRAM layout changed')
    return dict(all_execution_source_content_equal=True, only_source_difference=differences, fixed_SRAM_layout_equal=True, old_SRAM_usage={k: old['sram'][k] for k in sorted(used)}, new_SRAM_usage={k: new['sram'][k] for k in sorted(used)})

def launcher_binding(evidence, build, contract):
    """Verify actual PRG/ELF data embeds the newly decoded PNCZ identity."""
    from elftools.elf.elffile import ELFFile
    payload = evidence.read_bytes(Path(pinned(evidence, build['paired_payload'], 8 * LIMIT)))
    header = payload[:128]
    storage = contract['storage']['storage']
    identity = bytes.fromhex(storage['uuid']) + struct.pack('<4I', storage['sectors'], storage['file_bytes'], 1, 0)
    check(evidence, build['identity_hex'] == identity.hex(), 'Launcher storage identity differs')
    tag = struct.unpack('<2I', hashlib.sha256(json.dumps(dict(sources=build['sources'], header=header.hex(), identity=identity.hex()), sort_keys=True).encode()).digest()[:8])
    check(evidence, build['stage_build_tag_words'] == list(tag), 'Launcher build tag differs')
    binary = evidence.read_bytes(Path(pinned(evidence, artifact(evidence, build, 'launcher.bin'), 128 * 1024)))
    tns = evidence.read_bytes(Path(pinned(evidence, artifact(evidence, build, 'launcher-live-vfs-experimental.tns'), 128 * 1024)))
    sram = evidence.read_bytes(Path(pinned(evidence, artifact(evidence, build, 'compressed-sram.bin'), 128 * 1024)))
    check(evidence, tns == b'PRG\x00' + binary and sram in binary, 'PRG/binary/SRAM chain differs')
    binary_proofs = {name: elf_binary(evidence, pinned(evidence, artifact(evidence, build, name), 128 * 1024), blob) for name, blob in [('launcher.elf', binary), ('compressed-sram.elf', sram)]}
    observed = {}
    for name in ('launcher.elf', 'compressed-sram.elf'):
        with evidence.open_read(Path(pinned(evidence, artifact(evidence, build, name), 128 * 1024)), 'rb') as f:
            elf = ELFFile(f)
            symbols = elf.get_section_by_name('.symtab')
            for symbol, expected in [('pn_expected_header', header), ('pn_resource_sha', identity)]:
                hits = symbols.get_symbol_by_name(symbol) or []
                for sym in hits:
                    section = elf.get_section(sym['st_shndx'])
                    off = sym['st_value'] - section['sh_addr']
                    data = section.data()[off:off + sym['st_size']]
                    check(evidence, data == expected, 'Launcher ELF embeds another payload/container')
                observed[name + ':' + symbol] = len(hits)
    check(evidence, sum((v for k, v in observed.items() if k.endswith(':pn_expected_header'))) > 0 and sum((v for k, v in observed.items() if k.endswith(':pn_resource_sha'))) > 0 and (header in binary) and (identity in binary), 'new payload/container identity absent from actual Launcher')
    return dict(actual_PRG_and_SRAM_verified=True, ELF_binary_equality=binary_proofs, embedded_identity_symbols=observed, stage_build_tag_words=list(tag))

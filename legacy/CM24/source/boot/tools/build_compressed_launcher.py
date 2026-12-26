#!/usr/bin/env python3
"""Build a paired compressed RAM launcher; compilation is not boot validation."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "pn_launcher_payload", ROOT / "boot/tools/compressed_payload.py")
payload = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(payload)
RESOURCE_SPEC = importlib.util.spec_from_file_location(
    "pn_launcher_resource_envelope", ROOT / "boot/tools/resource_payload.py")
resource_envelope = importlib.util.module_from_spec(RESOURCE_SPEC)
RESOURCE_SPEC.loader.exec_module(resource_envelope)
RESOURCE_BYTES = 14_544_630
RESOURCE_SHA = "7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0"
MODELS = {"cx": 1, "cm": 2}
DECODER_NAMES = ("pn_compressed", "crc32", "memory", "LzmaDec", "Sha256", "stage_record")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_layout(nest=False):
    source = (ROOT / "boot/include/pn_sram_layout.h").read_text()
    layout = {name: int(value, 16) for name, value in re.findall(
        r"^#define (PN_[A-Z0-9_]+) (0x[0-9a-f]+)$", source, re.M)}
    required = {"PN_SRAM_WORK_BASE", "PN_SRAM_WORK_BYTES", "PN_SRAM_WORK_END",
                "PN_SRAM_STAGE", "PN_SRAM_STATIC_LIMIT", "PN_SRAM_STACK",
                "PN_SRAM_STACK_BYTES", "PN_SRAM_STATUS", "PN_SRAM_STATUS_BYTES",
                "PN_BOOT_CONTEXT_SRAM", "PN_BOOT_CONTEXT_BYTES", "PN_BOOT_RECORD",
                "PN_BOOT_RECORD_BYTES", "PN_BOOT_CONTEXT_DRAM", "PN_FINAL_TRAMPOLINE",
                "PN_NEST_CONTEXT_OFFSET", "PN_NEST_CONTEXT_BYTES"}
    if set(layout) != required:
        raise ValueError("SRAM layout must contain the exact shared integer contract")
    if (type(nest) is not bool or layout["PN_NEST_CONTEXT_OFFSET"] != 0x4e0 or
            layout["PN_NEST_CONTEXT_BYTES"] != 0x220 or
            re.findall(r"^#define PN_BOOT_CONTEXT_BYTES (0x[0-9a-f]+)$", source, re.M) !=
                ["0x000004e0", "0x00000700"]):
        raise ValueError("SRAM context variants differ from the exact reviewed ABI")
    layout["PN_BOOT_CONTEXT_BYTES"] = 0x700 if nest else 0x4e0
    if (layout["PN_SRAM_WORK_BASE"] != 0xa4000000 or
            layout["PN_SRAM_WORK_BYTES"] != 0x13800 or
            layout["PN_SRAM_WORK_END"] != 0xa4013800 or
            layout["PN_SRAM_WORK_BASE"] + layout["PN_SRAM_WORK_BYTES"] != layout["PN_SRAM_WORK_END"]):
        raise ValueError("This CM candidate is restricted to the reviewed conservative window")
    return layout


def validate_inputs(container, resource, model=None):
    """Reject an invalid complete stream or noncanonical official container."""
    info = payload.inspect_payload(container)
    payload.unpack_payload(container)
    if model is not None and info["model_mask"] != MODELS[model]:
        raise ValueError("explicit model disagrees with PNCZ target")
    if len(resource) != RESOURCE_BYTES or sha(resource) != RESOURCE_SHA:
        raise ValueError("resource must be the pinned official CAS 6.4.0.74 container")
    return info


def expected_header(container, resource):
    info = payload.inspect_payload(container)

    def array(name, data):
        lines = [", ".join(f"0x{value:02x}" for value in data[n:n + 16])
                 for n in range(0, len(data), 16)]
        return (f"static const uint8_t {name}[{len(data)}] = {{\n    " +
                ",\n    ".join(lines) + "\n};\n")

    return ("/* Generated from fully validated paired inputs. */\n"
            "#ifndef PN_EXPECTED_IMAGE_H\n#define PN_EXPECTED_IMAGE_H\n"
            "#include <stdint.h>\n"
            f"#define PN_GUEST_CAS 1u\n#define PN_EXPECTED_MODEL {info['model_mask']}u\n"
            f"#define PN_RESOURCE_BYTES {len(resource)}u\n" +
            array("pn_expected_header", container[:128]) +
            array("pn_resource_sha", hashlib.sha256(resource).digest()) +
            "#endif\n")


def source_paths():
    paths = [ROOT / "boot/src" / name for name in (
        "compressed_loader.c", "compressed_enter.S", "compressed_sram.c",
        "compressed_sram.S", "compressed_syscalls.S", "start.S", "validate.c",
        "quiesce.c", "resource_prepare.c", "stage_record.c", "sram_prepare.c", "runtime_binding.c", "platform_identity.c")]
    paths += [ROOT / "boot" / name for name in
              ("compressed_launch.ld", "loader.ld", "include/pn_boot.h",
               "include/pn_compressed_launch.h", "include/pn_legacy_lcd_context.h",
               "include/pn_sram_layout.h", "include/pn_platform_identity.h",
               "include/pn_watchdog_reset.h", "include/pn_stage_record.h",
               "include/pn_resource_prepare.h", "tools/check_pic.py",
               "tools/compressed_payload.py", "tools/build_compressed_launcher.py")]
    paths += sorted(path for path in (ROOT / "boot/compressed").rglob("*")
                    if path.is_file())
    paths.append(ROOT / "boot/tools/resource_payload.py")
    paths += [ROOT / "runtime" / name for name in ("runtime_record.h", "runtime_record.c", "runtime_hooks.S", "runtime_progress.S", "runtime_central.S", "nand_rearm.S", "nand_word_transfer.c", "vfs_lookup_failure.S", "runtime_record.ld", "ndless_imb.S", "ndless_imb.ld", "build.py")]
    paths += [ROOT / "boot/cm-v19-join" / name for name in ("pre_mmu.S", "runtime.ld")]
    return sorted(set(paths))


def file_hashes(paths, base=None):
    if base is None:
        base = ROOT
    return {str(path.relative_to(base)): sha(path.read_bytes()) for path in paths}


def inspect_sram(path, binary, layout):
    from elftools.elf.elffile import ELFFile
    sram_base = layout["PN_SRAM_STAGE"]
    sram_limit = layout["PN_SRAM_STATIC_LIMIT"]
    stack_top = layout["PN_SRAM_STACK"]
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.header["e_machine"] != "EM_ARM" or elf.header["e_entry"] != sram_base:
            raise ValueError("SRAM image has the wrong architecture or entry")
        symbols = {sym.name: sym["st_value"]
                   for sym in elf.get_section_by_name(".symtab").iter_symbols()}
        if not sram_base < symbols["__bss_start"] <= symbols["__bss_end"] <= sram_limit:
            raise ValueError("SRAM data overlaps the reserved stack/status region")
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD" or not segment["p_memsz"]:
                continue
            address, size = segment["p_paddr"], segment["p_memsz"]
            if (segment["p_vaddr"] != address or
                    not sram_base <= address <= address + size <= sram_limit or
                    segment["p_filesz"] > size):
                raise ValueError("SRAM ELF segment is outside the reserved region")
        if not 0 < len(binary) <= sram_limit - sram_base:
            raise ValueError("SRAM copy bytes exceed the reserved region")
        return {"entry_address": sram_base, "copy_bytes": len(binary),
                "bss_start": symbols["__bss_start"], "bss_end": symbols["__bss_end"],
                "static_bytes": symbols["__bss_end"] - sram_base,
                "stack_bottom": sram_limit, "stack_top": stack_top,
                "stack_bytes": stack_top - sram_limit,
                "status_address": layout["PN_SRAM_STATUS"],
                "status_bytes": layout["PN_SRAM_STATUS_BYTES"],
                "work_base": layout["PN_SRAM_WORK_BASE"],
                "work_bytes": layout["PN_SRAM_WORK_BYTES"],
                "work_end_exclusive": layout["PN_SRAM_WORK_END"],
                "boot_context_address": layout["PN_BOOT_CONTEXT_SRAM"],
                "boot_context_bytes": layout["PN_BOOT_CONTEXT_BYTES"],
                "fixed_boot_record_address": layout["PN_BOOT_RECORD"],
                "fixed_boot_record_bytes": layout["PN_BOOT_RECORD_BYTES"],
                "final_trampoline_bytes": symbols["pn_compressed_final_end"] - symbols["pn_compressed_final_begin"]}


def build(container_path, resource_path, output_dir, model=None, stage_record_address=None):
    container, resource = container_path.read_bytes(), resource_path.read_bytes()
    info = validate_inputs(container, resource, model)
    if info["model_mask"] != 2 or stage_record_address != 0x90030f00:
        raise ValueError("this diagnostic is restricted to CM and the audited 64-byte slot at 0x90030f00")
    runtime_manifest_path = ROOT.parent / "build/runtime-r1/manifest.json"
    runtime_manifest = json.loads(runtime_manifest_path.read_text())
    if sha(container) != runtime_manifest["artifacts"]["payload.pncz.tns"]["sha256"]:
        raise ValueError("runtime binding requires the exact new paired candidate PNCZ")
    for identity in runtime_manifest["source_pins"]:
        if sha(Path(identity["path"]).read_bytes()) != identity["sha256"]:
            raise ValueError("runtime source differs from compiled module")
    sources = source_paths()
    before = file_hashes(sources)
    layout = read_layout()
    out = output_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    log_path = out / "build.log"
    commands = []
    tool = "/work/phoeNirvana-recovery-20261205/toolchain/bin/arm-none-eabi-"
    cc, objcopy = tool + "gcc", tool + "objcopy"
    includes = ["-I" + str(ROOT / "boot/include"),
                "-I" + str(ROOT / "boot/compressed"),
                "-I" + str(ROOT / "boot/compressed/freestanding"), "-I" + str(ROOT / "runtime"),
                "-I" + str(ROOT / "boot/compressed/vendor/7zip"), "-I" + str(out)]
    common = ["-Os", "-mcpu=arm926ej-s", "-marm", "-ffreestanding",
              "-fno-builtin", "-fno-stack-protector", "-fno-jump-tables",
              "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
              "-ffunction-sections", "-fdata-sections", "-fstack-usage",
              "-DZ7_SFX", "-Wall", "-Wextra", "-Werror", *includes]
    (out / "expected_image.h").write_text(expected_header(container, resource))
    build_identity = {"source_sha256": before, "container_sha256": sha(container),
                      "stage_record_address": stage_record_address, "stage_record_bytes": 64,
                      "stage_record_format": 0x00400001}
    build_digest = hashlib.sha256(json.dumps(build_identity, sort_keys=True,
                                            separators=(",", ":")).encode()).digest()
    build_tag = [int.from_bytes(build_digest[n:n+4], "little") for n in (0, 4)]
    (out / "pn_stage_build.h").write_text(
        "/* Generated source/input identity, not the final launcher hash. */\n"
        "#ifndef PN_STAGE_BUILD_H\n#define PN_STAGE_BUILD_H\n" +
        f"#define PN_STAGE_RECORD_ADDRESS 0x{stage_record_address:08x}\n" +
        f"#define PN_STAGE_BUILD_TAG0 0x{build_tag[0]:08x}\n" +
        f"#define PN_STAGE_BUILD_TAG1 0x{build_tag[1]:08x}\n#endif\n")

    def run(command):
        command = [str(item) for item in command]
        commands.append(command)
        result = subprocess.run(command, cwd=out, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        with log_path.open("a") as log:
            log.write(json.dumps(command) + "\n" + result.stdout + "\n")
        (out / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
        if result.returncode:
            raise RuntimeError(f"build command failed ({result.returncode}); see {log_path}")
        return result.stdout

    def compile_file(source, directory, pie=False):
        directory.mkdir(parents=True, exist_ok=True)
        obj = directory / (source.name + ".o")
        flags = common + (["-fpie"] if pie else ["-fno-pie"])
        if source.suffix == ".c":
            flags += ["-std=c11"]
        run([cc, *flags, "-c", source, "-o", obj])
        return obj

    # Each candidate starts with a new output directory, so no cached decoder
    # can be linked against a changed header. Standalone make also tracks .d
    # header dependencies. PIC helpers are still compiled separately below.
    decoder_dir = out / "objects/decoder"
    run(["make", "-C", ROOT / "boot/compressed", "OUT=" + str(decoder_dir), "TOOLCHAIN=" + tool,
         "STAGE_FLAGS=-DPN_STAGE_ENABLED -I" + str(ROOT / "boot/include") + " -I" + str(out)])
    decoder_objects = [decoder_dir / (name + ".o")
                       for name in DECODER_NAMES]
    object_hashes = file_hashes(decoder_objects, base=out)
    dependency_hashes = file_hashes([path.with_suffix(".d") for path in decoder_objects], base=out)
    sram_objects = [compile_file(ROOT / "boot/src" / name, out / "objects/sram")
                    for name in ("compressed_sram.S", "compressed_sram.c", "runtime_binding.c")]
    sram_elf, sram_bin = out / "compressed-sram.elf", out / "compressed-sram.bin"
    sram_linker = out / "compressed-sram.generated.ld"
    run([cc, "-E", "-P", "-x", "c", "-I" + str(ROOT / "boot/include"),
         ROOT / "boot/compressed_launch.ld", "-o", sram_linker])
    run([cc, "-nostdlib", "-mcpu=arm926ej-s", "-marm",
         "-Wl,--gc-sections,-T," + str(sram_linker) +
         ",-Map," + str(out / "compressed-sram.map"),
         *sram_objects, *decoder_objects, "-lgcc", "-o", sram_elf])
    run([objcopy, "-O", "binary", sram_elf, sram_bin])
    sram_data = sram_bin.read_bytes()
    sram_info = inspect_sram(sram_elf, sram_data, layout)
    (out / "sram_blob.S").write_text(
        '.section .rodata.pn_sram_blob,"a",%progbits\n.balign 8\n'
        '.global pn_sram_blob\n.hidden pn_sram_blob\npn_sram_blob:\n'
        '.incbin "compressed-sram.bin"\n'
        '.global pn_sram_blob_end\n.hidden pn_sram_blob_end\npn_sram_blob_end:\n'
        '.section .note.GNU-stack,"",%progbits\n')
    launcher_sources = [ROOT / "boot/src" / name for name in (
        "start.S", "compressed_loader.c", "compressed_enter.S",
        "compressed_syscalls.S", "validate.c", "quiesce.c", "resource_prepare.c", "stage_record.c", "sram_prepare.c", "runtime_binding.c", "platform_identity.c")]
    launcher_sources += [ROOT / "boot/compressed" / name for name in
                         ("crc32.c", "memory.c", "vendor/7zip/Sha256.c")]
    launcher_sources.append(out / "sram_blob.S")
    launcher_objects = [compile_file(source, out / "objects/launcher", pie=True)
                        for source in launcher_sources]
    launcher_elf, launcher_bin = out / "launcher.elf", out / "launcher.bin"
    run([cc, "-nostdlib", "-mcpu=arm926ej-s", "-marm",
         "-Wl,--gc-sections,--emit-relocs,-T," + str(ROOT / "boot/loader.ld") +
         ",-Map," + str(out / "launcher.map"),
         *launcher_objects, "-lgcc", "-o", launcher_elf])
    pic_log = run([sys.executable, ROOT / "boot/tools/check_pic.py", launcher_elf])
    (out / "pic-audit.txt").write_text(pic_log)
    run([objcopy, "-O", "binary", launcher_elf, launcher_bin])
    after = file_hashes(sources)
    if after != before or file_hashes(decoder_objects, base=out) != object_hashes:
        raise RuntimeError("a build source or decoder object changed during compilation; rebuild in a new directory")
    launcher = b"PRG\0" + launcher_bin.read_bytes()
    (out / "launcher.tns").write_bytes(launcher)
    (out / "payload.pncz.tns").write_bytes(container)
    resource_document = resource_envelope.pack_resource(resource)
    resource_document_info = resource_envelope.inspect_resource(resource_document)
    (out / "resource.pnrs.tns").write_bytes(resource_document)
    deliverables = [out / name for name in
                    ("launcher.tns", "payload.pncz.tns", "resource.pnrs.tns",
                     "launcher.elf", "launcher.bin", "compressed-sram.elf",
                     "compressed-sram.bin", "compressed-sram.generated.ld",
                     "expected_image.h", "pn_stage_build.h")]
    manifest = {
        "schema": "phoeNirvana-compressed-launcher-build-v1",
        "runtime_record_module": {"manifest_path": str(runtime_manifest_path), "manifest_sha256": sha(runtime_manifest_path.read_bytes()), "module": runtime_manifest["module"], "post_raw_verification_mutation": {"address": 0x11536ee0, "bytes":32, "initial_preimage": "all zero", "purpose": "exact build/attempt binding only"}},
        "stage_record": {**build_identity, "build_identity_sha256": build_digest.hex(),
                         "build_tag_words": build_tag, "commit": "(~CRC32(bytes0..55))|1",
                         "physical_validation": "pending"},
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "model": "cm" if info["model_mask"] == 2 else "cx",
        "payload": info,
        "official_resource": {"bytes": len(resource), "sha256": sha(resource)},
        "resource_document": resource_document_info,
        "sram": sram_info,
        "sram_layout": {"constants": layout,
                        "scope": "Conservative CM ownership and per-attempt verified window; not a measurement of SRAM capacity."},
        "source_sha256": before, "decoder_object_sha256": object_hashes,
        "decoder_object_origin": "fresh-private-output-directory",
        "decoder_dependency_sha256": dependency_hashes,
        "toolchain": {"compiler_sha256": sha(Path(cc).read_bytes()),
                      "compiler_version": run([cc, "--version"]).splitlines()[0]},
        "artifacts": {path.name: {"bytes": path.stat().st_size,
                                 "sha256": sha(path.read_bytes())}
                      for path in deliverables},
        "pic_relocation_audit": "passed",
        "functional_validation": "not-executed-by-builder",
        "hardware_validation": "not-established-by-compilation"}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", "--payload", dest="container", type=Path, required=True)
    parser.add_argument("--resource", type=Path, required=True,
                        help="the unchanged official CAS 6.4.0.74 .tcc2 container")
    parser.add_argument("--model", choices=MODELS)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--stage-record-address", type=lambda x: int(x, 0), required=True)
    args = parser.parse_args()
    try:
        manifest = build(args.container, args.resource, args.output_dir, args.model, args.stage_record_address)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"compressed launcher build rejected: {error}\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()


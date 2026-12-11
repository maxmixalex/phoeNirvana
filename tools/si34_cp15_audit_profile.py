#!/usr/bin/env python3
"""Apply a separate host observation profile to a verified model copy.

The locked imported core is never edited. The exact original site-map fallback,
65,536 entry limit, CP15 implementation and NAND mutation semantics are kept.
"""
import hashlib
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]


def pin(path):
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def apply(build):
    audit = Path(build) / 'core-usb-pmu-pl022-v2/nand_audit.inc'
    source = ROOT / 'models/firebird/core-usb-pmu-pl022-v2/nand_audit.inc'
    if audit.read_bytes() != source.read_bytes():
        raise ValueError('audit profile requires the exact locked base')
    before = pin(audit)
    text = audit.read_text()

    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError('audit anchor changed: ' + old[:80])
        text = text.replace(old, new)

    replace('static bool pn_audit_readonly() {',
            '#include "mva_runs.inc"\nstatic bool pn_audit_readonly() {')
    replace('    pn_audit_export_delta();', '    pn_mva_flush();\n    pn_audit_export_delta();')
    coverage = [line for line in text.splitlines(keepends=True)
                if '\\"kind\\":\\"audit-coverage\\"' in line]
    if len(coverage) != 1:
        raise ValueError('coverage footer anchor changed')
    replace(coverage[0], '')
    replace('    if(fflush(pn_audit_file)||fclose(pn_audit_file))',
            '    pn_mva_coverage();\n    if(ferror(pn_audit_file)||fflush(pn_audit_file))_exit(91);\n' +
            coverage[0] + '    if(ferror(pn_audit_file)||fflush(pn_audit_file)||fclose(pn_audit_file))')
    replace('legacy-cm-nand-audit/1', 'legacy-cm-nand-audit/2-mva-runs')
    replace('static void pn_audit_event(const char *kind,uint32_t value) {\n    if(!pn_audit_on())return;',
            'static void pn_audit_event(const char *kind,uint32_t value) {\n    if(!pn_audit_on())return;\n    pn_mva_flush();')
    replace('extern "C" void pn_audit_cp15(uint32_t insn,uint32_t value) {\n    if(!pn_audit_on())return;',
            'extern "C" void pn_audit_cp15(uint32_t insn,uint32_t value) {\n    if(!pn_audit_on())return;\n    if (pn_mva_observe(uint32_t(arm.reg[15]), insn, value)) return;')
    replace('extern "C" void pn_audit_controller(uint32_t addr,uint32_t value) {\n    if(!pn_audit_on())return;',
            'extern "C" void pn_audit_controller(uint32_t addr,uint32_t value) {\n    if(!pn_audit_on())return;\n    pn_mva_flush();')
    helper = ROOT / 'models/profiles/si34-cp15-audit/mva_runs.inc'
    shutil.copyfile(helper, audit.parent / helper.name)
    audit.write_text(text)
    return dict(schema='si34-host-cp15-mva-audit-profile/1', before=before,
                after=pin(audit), helper=pin(helper), tool=pin(Path(__file__)),
                guest_CP15_code_changed=False, NAND_semantics_changed=False,
                snapshot_layout_changed=False, bounded_state_bytes=56,
                exact_opcode='0xee080f37', stride=1024, maximum_run_count=4194304,
                fallback_site_limit_unchanged=True,
                acceptance_requires_zero_process_exit_and_final_coverage=True,
                encoding='mva-u32-step1024-v1', observation='pre-effect-hook')

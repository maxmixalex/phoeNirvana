#!/usr/bin/env python3
"""Prepare a distinct opt-in, unqualified gated-OTG diagnostic model.

Rebuild the already reviewed VBUS source first, then apply only the documented
read diagnostic. Never rewrite the accepted model or default gate semantics.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from si34_usb_cable_profile import prepare as prepare_vbus, pin, replace, ROOT

PROFILE=ROOT/'models/profiles/si34-cm-power-reference'


def prepare(source,out):
    base=prepare_vbus(source,out)
    (out/'SOURCE.json').rename(out/'VBUS-SOURCE.json')
    helpers=[]
    for name in ('gated_otg.inc','gated_otg_frontend.inc'):
        shutil.copy2(PROFILE/name,out/name);helpers.append(pin(PROFILE/name))
    changed=[]
    p=out/'core-usb-pmu-pl022-v2/usb.c';s=p.read_text()
    s=replace(s,'usb_state usb;','usb_state usb;\n#include "../gated_otg.inc"')
    s=replace(s,'    if (!missing) return true;','    if (!missing) return true;\n'
        '    if (pn_gated_otg_diagnostic_allow(address, width, writing, missing)) return true;')
    p.write_text(s);changed.append(pin(p))
    p=out/'headless-usb-pmu-pl022-v2/main.cpp';s=p.read_text()
    s=replace(s,'#include "../usb_cable_frontend.inc"',
        '#include "../usb_cable_frontend.inc"\n#include "../gated_otg_frontend.inc"')
    s=replace(s,'        else if (arg == "--usb-vbus-at-us") {',
        '        else if (arg == "--diagnostic-gated-otg-read") pn_gated_otg_diagnostic_enabled = true;\n'
        '        else if (arg == "--usb-vbus-at-us") {')
    s=replace(s,'    observed_model = model;',
        '    if (pn_gated_otg_diagnostic_enabled && (observe_only || !snapshot_in || payload ||\n'
        '            !loads.empty() || !stores.empty() || !registers.empty() || have_entry ||\n'
        '            have_redirect || have_features || create_flash || !trace_path || !summary_path ||\n'
        '            !guest_time_limit_ns || !stop_on_bad || !stop_on_fault || send_os_path ||\n'
        '            !usb_actions.empty() || usb_descriptors_requested ||\n'
        '            !usb_resets.empty() || !timed_usb_resets.empty())) {\n'
        '        fprintf(stderr, "Gated OTG diagnostic requires bounded normal snapshot execution, stop checks, receipts and idle host USB\\n"); return 2;\n'
        '    }\n    observed_model = model;')
    s=replace(s,'    pn_cable_summary(out);','    pn_cable_summary(out);\n    pn_gated_otg_summary(out);')
    s=replace(s,'         "  --usb-vbus-at-us US 0|1',
        '         "  --diagnostic-gated-otg-read  UNQUALIFIED read-only retained B0 OTGSC access\\n"\n'
        '         "  --usb-vbus-at-us US 0|1')
    p.write_text(s);changed.append(pin(p))
    p=out/'model_profile.h';p.write_text('#define PHOE_MODEL_PROFILE "si34-cm-gated-otg-diagnostic-v2"\n'
        '#define PHOE_UART_SNAPSHOT_JSON "true"\n');changed.append(pin(p))
    r=dict(schema='si34-cm-power-reference-model-source/1',base_VBUS_source=pin(out/'VBUS-SOURCE.json'),
        parent_source=base,source_root=str(source.resolve()),profile_inputs=helpers+[pin(__file__)],
        changed_from_VBUS=changed,default_gate_fault_preserved=True,explicit_diagnostic_option_required=True,
        value_source='existing serialized OTGSC; all control/sticky/input bits unchanged',
        no_caller_PC_whitelist=True,no_register_or_CPU_injection=True,snapshot_layout_changed=False,
        compiled=False,guest_executed=False,NAND_opened=False,
        physical_accessibility_verified=False,whole_system_power_qualified=False,
        limits=['Diagnostic abstraction for the observed stock31 ID query after normal USB gate shutdown',
            'Actual always-on/clock-domain accessibility is unknown; no CM electrical qualification',
            'Only aligned B0 OTGSC word read, known B0 device-or-idle/B4idle and canonical serialized input levels',
            'No gated input changes, register writes, other registers, B4 access, endpoint or bus activity admitted',
            'Bounded per-access trace and complete count; default without opt-in remains the prior failure',
            'Later native software paths observed under this abstraction cannot establish deep-sleep qualification'])
    (out/'SOURCE.json').write_text(json.dumps(r,indent=2)+'\n');return r


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--build',action='store_true');a=p.parse_args();r=prepare(a.source_root,a.output)
    if a.build:
        if shutil.disk_usage(a.output).free<1400*1024*1024:raise ValueError('1400 MiB build gate')
        command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']
        with(a.output/'build.log').open('w')as log:
            subprocess.run(command,cwd=a.output/'headless-usb-pmu-pl022-v2',stdout=log,stderr=subprocess.STDOUT,check=True)
        r.update(compiled=True,command=command,binary=pin(a.output/'headless-usb-pmu-pl022-v2/phoe-harness'))
        (a.output/'build.json').write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(source=pin(a.output/'SOURCE.json'),compiled=r['compiled'])))


if __name__=='__main__':main()

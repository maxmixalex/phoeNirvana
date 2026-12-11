#!/usr/bin/env python3
"""Host-only original sample-copy analysis and pending native leaf contract.

No emulator, original file API, snapshot or media is opened by this tool.
The leaf contract is deliberately not an executable whole-copy admission.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile

BASE = 0x10000000
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
PROFILE_SHA = '0901c0ad9d94be4c4f44d71efa0e3b1d375222b826052fde72bbb6c62150e611'
HOME_SHA = '795ff20d719dcb5ac5716d4473056aea7d94e9f00b9ed1d2dab571e218c548a3'
INVENTORY_SHA = '299761f9f16994e17da2e43e8f6febb8a10438e7909dc0a40081687163e0a182'
RANGES = {
    'locale_match': (0x1002da74, 0x1002dab8),
    'trim_line': (0x1002dab8, 0x1002dadc),
    'copy_helper': (0x1002dadc, 0x1002dccc),
    'copy_loop': (0x1002dccc, 0x1002dea0),
    'startup': (0x1002e1bc, 0x1002e520),
    'marker_read_probe': (0x100266b0, 0x100266e4),
    'fopen_wrapper': (0x10020f50, 0x10020f6c),
    'locale_change_body': (0x10a3eff0, 0x10a3f0b0),
    'locale_change_comparison': (0x10a3f0b0, 0x10a3f158),
    'fgets': (0x10424208, 0x10424358),
    'feof': (0x104240a8, 0x104240d8),
    'ferror': (0x104240d8, 0x10424108),
    'getc_buffer_and_error': (0x104286a4, 0x10428880),
    'getc_text_mode': (0x10428880, 0x10428920),
}
BRANCHES = [
    (0x1002ddb8, 14, True, 0x10424208),
    (0x1002ddcc, 14, True, 0x1002dab8),
    (0x1002ddfc, 14, True, 0x10424208),
    (0x1002de04, 0, False, 0x1002de68),
    (0x1002de0c, 14, True, 0x1002da74),
    (0x1002de4c, 14, True, 0x1002dadc),
    (0x1002de6c, 14, True, 0x1042403c),
    (0x1002de74, 14, True, 0x104948cc),
    (0x1002de78, 14, False, 0x1002dd64),
    (0x1002e200, 14, True, 0x100266b0),
    (0x1002e358, 0, False, 0x1002e43c),
    (0x1002e394, 14, True, 0x1002dccc),
    (0x1002e3b4, 14, True, 0x10020f50),
    (0x1002e3bc, 0, False, 0x1002e3c4),
    (0x100266c4, 14, True, 0x10020f50),
    (0x100266d4, 14, True, 0x1042403c),
    (0x10a3f100, 14, True, 0x104262cc),
    (0x10a3f108, 0, False, 0x10a3f130),
    (0x10a3f12c, 14, True, 0x10a3eff0),
    (0x10a3f018, 14, True, 0x1002dccc),
]
WORDS = {
    0x1002e220: 0x13a00000, 0x1002e224: 0x03a00001,
    0x1002e228: 0xe5860000, 0x1002e3c8: 0xe3a03000,
    0x1002e3d0: 0xe5863000, 0x104240c4: 0xe594000c,
    0x104240c8: 0xe2000010, 0x104240f4: 0xe594000c,
    0x104240f8: 0xe2000c02, 0x10428810: 0xe3813010,
    0x10428780: 0xe38cec02,
}

def require(value, why):
    if not value:
        raise ValueError(why)

def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

def read_pin(path, expected=None):
    path = Path(path).absolute()
    require(path.is_file() and not path.is_symlink(), 'regular original input required')
    data = path.read_bytes()
    value = dict(path=str(path), **identity(data))
    require(expected is None or value['sha256'] == expected, 'original input identity differs: ' + str(path))
    return data, value

def branch(raw, pc):
    word = struct.unpack_from('<I', raw, pc-BASE)[0]
    require((word >> 25) & 7 == 5, 'not ARM B/BL')
    immediate = word & 0xffffff
    if immediate & 0x800000:
        immediate -= 1 << 24
    return (word >> 28, bool((word >> 24) & 1), pc+8+4*immediate)

def code_proof(raw):
    require(len(raw) == 22249472 and identity(raw)['sha256'] == RAW_SHA, 'exact CM24 copy code required')
    for pc, cond, link, target in BRANCHES:
        require(branch(raw, pc) == (cond, link, target), 'original branch contract differs')
    for pc, expected in WORDS.items():
        require(struct.unpack_from('<I', raw, pc-BASE)[0] == expected, 'original word contract differs')
    return dict(ranges=[dict(name=name, start=lo, end=hi, **identity(raw[lo-BASE:hi-BASE])) for name, (lo, hi) in RANGES.items()],
                branches=[dict(pc=pc, condition=cond, link=link, target=target) for pc, cond, link, target in BRANCHES],
                decoded_fixed_words=[dict(pc=pc, word=value) for pc, value in WORDS.items()],
                execution=False, indirect_reachability_complete=False)

def leaf_fixture():
    return dict(
        kind='pending-original-native-line-reader-and-trim-component', executable=False,
        full_copy_loop_entry_executed=False, full_original_setup_executed=False,
        original_sample_copy_or_GUI_pass=False,
        prerequisite='Completed exact experimental e268 create/reopen receipt with actual SQLite/source/derived-script pins; not available to this preparation.',
        input='New experimental logical resource component output only; no Home NAND or existing user volume.',
        setup='Reuse exact original VFS/REL/E/H/J/I setup and single-task/allocator fixture from the independently reviewed e268 harness. New derivation and request must be frozen separately; original monitor/request cannot execute changed harness bytes.',
        file_path='H:/copysamples', mode='r', expected_file=dict(bytes=1, sha256=hashlib.sha256(b'\n').hexdigest()),
        native_calls=[
            dict(role='open', entry=0x104245bc, ABI='FILE *(const char *, const char *)', expected='non-NULL original FILE pointer'),
            dict(role='initial_error', entry=0x104240d8, ABI='int(FILE *)', expected=0),
            dict(role='initial_EOF', entry=0x104240a8, ABI='int(FILE *)', expected=0),
            dict(role='line_1', entry=0x10424208, ABI='char *(char *, int, FILE *)', size=256, expected='same buffer; LF,NUL; external canaries unchanged'),
            dict(role='trim_1', entry=0x1002dab8, ABI='void-like (char *, unsigned)', size=256, expected='buffer[0]=0 and buffer[255]=0; no r0 return contract'),
            dict(role='line_2', entry=0x10424208, ABI='char *(char *, int, FILE *)', size=256, expected=0),
            dict(role='final_EOF', entry=0x104240a8, ABI='int(FILE *)', expected=16),
            dict(role='final_error', entry=0x104240d8, ABI='int(FILE *)', expected=0),
            dict(role='close', entry=0x1042403c, ABI='int(FILE *)', expected=0),
        ],
        ownership='Allocate buffers only in existing bounded component work RAM; use actual original fopen FILE object. Do not fabricate FILE fields, replace fgets/getc, synthesize read returns or resume a saved GUI CPU.',
        required_receipt='Complete native call arguments/returns/r4-r11/SP/CPU-mode; exact original code; per-call trace intervals; native EOF and ferror; close in finally if live; zero logical writes/discards/formats; before/after backing hash and generation equal; full raw trace and fixed output role pins.',
        limit_scope='Retain original per-call limits and reviewed outer process-group/output/RSS/disk bounds. Current 930s request and 17+3 output roles are immutable; a new request/schema is required if outputs or worker change.',
        not_proved=['execution of 0x1002dccc as a whole', 'temporary wb copy and directory setup', 'normal startup or language UI', 'marker persistence across restart', 'user-document no-overwrite behavior'],
    )

def build(raw_path, profile_path, home_path, inventory_path):
    raw, raw_pin = read_pin(raw_path, RAW_SHA)
    profile_bytes, profile_pin = read_pin(profile_path, PROFILE_SHA)
    home_bytes, home_pin = read_pin(home_path, HOME_SHA)
    inventory_bytes, inventory_pin = read_pin(inventory_path, INVENTORY_SHA)
    profile, home, inventory = map(json.loads, (profile_bytes, home_bytes, inventory_bytes))
    require(profile['sample_policy'] == 'experimental-empty-copy-list' and profile['samples_retained'] is False, 'experimental profile identity')
    selected = Path(profile_path).parent/'phoe-os.tcc2'
    payload, payload_pin = read_pin(selected)
    declared = next(row for row in profile['files'] if row['path'] == 'phoe-os.tcc2')
    require(identity(payload) == {k: declared[k] for k in ('bytes', 'sha256')}, 'selected E payload differs')
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        samples = archive.read('samples.zip')
    with zipfile.ZipFile(io.BytesIO(samples)) as archive:
        require(archive.read('copysamples') == b'\n', 'exact one LF copy list required')
    require(home['first_start_flag']['value'] == 0 and home['selected_sample_locale']['text'] == 'en', 'actual Home observation differs')
    require(inventory['source_pair']['Home_RESULT'] == home['result'] and inventory['samples_retained'] is True and inventory['initialized_marker_readable'] is True, 'actual retained-sample Home boundary differs')
    require(inventory['initialized_marker']['bytes'] == 0 and inventory['en_samples_all_found'] is True, 'actual marker/sample evidence differs')
    report = dict(schema='si34-original-sample-copy-followup/1', tool=read_pin(__file__)[1],
        sources=dict(original_raw=raw_pin, experimental_profile=profile_pin, experimental_E=payload_pin, actual_Home_objects=home_pin, actual_retained_sample_inventory=inventory_pin),
        original_code=code_proof(raw),
        conclusions=[
            'Single LF is a zero-complete-pair list. First fgets returns LF; trim writes NUL at buffer[0] and bounded buffer[255]. The source scratch string locales/ is constructed, but second fgets NULL branches to cleanup before locale matching, destination construction, or any sample-document copy.',
            'The original parser does not distinguish EOF from read error at the NULL branch. Native EOF=16 and ferror=0 must be checked independently; a NULL return alone is not successful-I/O evidence.',
            'The first-start probe opens initialized in r and closes without reading content. Startup stores the inverse of open success into 0x11458c4c. Readability, not marker content or a Documents pathname byte, selects the first-start branch.',
            'After the copy routine returns and Welcome returns, startup attempts marker fopen(w)/close; failure to open skips close but still clears RAM first-start to zero. Copy-loop return is not checked. This cannot prove persistent success or power-loss safety.',
            'Readable persistent marker suppresses the known first-start caller on a later startup. Missing/unreadable marker can repeat the flow. One LF introduces no back edge to initialization; it does not guarantee later marker persistence.',
            'Known language-settings caller compares current and selected locale over seven bytes. Equality skips 0x10a3eff0; a changed selection calls the copy loop at 0x10a3f018 without first-start-marker gating. Indirect callers remain outside this static completeness claim.',
            'Original helper opens destination wb; neither the list loop nor the marker is a same-name user-document protection rule. The LF path avoids the sample-document helper, but still performs directory setup and temporary wb copy. It is not a live installer.',
        ],
        actual_retained_Standard=dict(Home_result=home['result'], first_start_flag=home['first_start_flag'], locale=home['selected_sample_locale'],
             marker=inventory['initialized_marker'], matching_original_samples=[row for row in inventory['sample_content_matches'] if row['matching_Documents_files']],
             sample_document_bytes=434805, whole_inventory_files=inventory['files'], complete_persistent_inventory=inventory['complete_persistent_inventory'],
             samples_retained=True, experimental_profile_used=False),
        pending_native_leaf_fixture=leaf_fixture(),
        minimum_actual_GUI_regression=[
            'Build a separately bound experimental candidate and fresh volume; do not reuse r6 resource identity/completion. Verify H one LF and complete native EOF/close first.',
            'Ordinary Launcher on the fresh candidate; normal language/font/Welcome input and directly reviewed frames through actual 6.4 Home. Observe first-start caller, temporary-list cleanup, marker attempt, final flag and errors without changing CPU state.',
            'Exact readonly persistent inventory: marker is readable with EOF/close; no copied sample TNS; retained E/I/J/fonts/locales and eight library TNS retain their original identities. Do not infer file existence from absent active handles.',
            'Normal return and ordinary relaunch: no first-start dialog/copy caller, same durable marker and user-document bytes; the previous Standard retained-sample Home cannot supply this result.',
            'From actual observed settings UI, same-language control then a different supported language and return: record whether direct caller executes, confirm LF cleanup and no new/overwritten documents. Do not invent menu events.',
            'Create and save a user sentinel with an original sample display name by ordinary UI in the experimental system; compare full contents after language change and normal return/relaunch. No original wb helper is used as an optional importer.',
        ],
        GUI_watch_plan=dict(kind='pending-address-set-only-not-executable-UI', PCs=[0x1002e200,0x1002e204,0x1002e394,0x1002dd58,0x1002ddbc,0x1002de00,0x1002de0c,0x1002de4c,0x1002de6c,0x1002de74,0x1002e3b8,0x1002e3d0,0x10a3f018],
                            limit_per_PC=64, record_saturation_must_be_reported=True, runtime_code_equal_required=True, first_copy_stage_can_span_segments=True),
        scope=dict(host_static_preparation_only=True, original_ARM_executed=False, media_opened=False, new_large_file=False,
                   experimental_first_copy_passed=False, experimental_GUI_passed=False, optional_import_implemented=False))
    for value in report['sources'].values():
        require(read_pin(value['path'])[1] == value, 'input changed during preparation')
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'profile', 'home-objects', 'inventory', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    result = build(args.raw, args.profile, args.home_objects, args.inventory)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps(read_pin(args.output)[1]))

if __name__ == '__main__':
    main()

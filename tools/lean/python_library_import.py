"""Explicit original-ARM fresh-volume library import contract.

The historical fixture stays unchanged; its single-task limits still apply.
This helper creates no volume and executes no guest code by itself.
"""
import hashlib
import struct
from lean.python_library_profiles import require, PYTHON_SCHEMA, PYTHON_LIBRARIES
SAMPLES_OFF_SCHEMA = 'phoe-resource-profile/5-python-libraries-samples-off'

SCHEMA = 'si2-strict-resource-rebuild/2-python-libraries'
MKDIR = 0x104cbfdc
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
DIRECTORIES = ['A:\\documents', 'A:\\documents\\PyLib']


def derive_harness(source, raw, profile, tools):
    require(profile['schema'] in (PYTHON_SCHEMA, SAMPLES_OFF_SCHEMA), 'explicit library profile required')
    require(hashlib.sha256(raw).hexdigest() == RAW_SHA, 'original CM24 image required')
    require(struct.unpack_from('<I', raw, 0x4cd618+15*4)[0] == MKDIR,
            'original VFS directory-create slot differs')
    require(hashlib.sha256(raw[0x4969f0:0x496a28]).hexdigest() ==
            'dfa395c7aee0e7b85d5bccbaabaebebd513a732d1e397ee8ea89e1823f4a8004',
            'original directory-create dispatch changed')
    from si34_inner_capacity import contract
    contract(raw)
    before = "  state['files']=[]\n  for target,payload in files:"
    inserted = "\n".join([
        "  sys.path.insert(0,"+repr(str(tools))+")",
        "  from si34_inner_capacity import decode_output",
        "  state['library_directories']=[];state['library_capacity']=[]",
        "  def library_capacity(phase):",
        "   addr=0x3000a300;u.mem_write(addr,bytes([0xa5])*32)",
        "   ok(0x104caed4,0,addr+4,addr+8,addr+12,addr+16)",
        "   data=bytes(u.mem_read(addr,32));state['library_capacity'].append(dict(phase=phase,call_index=len(state['calls'])-1,output_hex=data.hex(),decoded=decode_output(data)))",
        "  library_capacity('before_library_import_or_readback')",
        "  if cli.create:",
        "   for target in "+repr(DIRECTORIES)+":",
        "    addr=0x30007a00;u.mem_write(addr,target.encode()+b'\\0');ok(0x104cbfdc,addr)",
        "    state['library_directories'].append(dict(path=target,call_index=len(state['calls'])-1))",
        "  state['files']=[]",
        "  for target,payload in files:"])
    archive_check = "    with zipfile.ZipFile(io.BytesIO(payload))as z:assert z.testzip()is None"
    library_check = "\n".join([
        "    if target in ('A:\\\\phoe-os.tcc2','A:\\\\phoe-embed.zip'):",
        "     with zipfile.ZipFile(io.BytesIO(payload))as z:assert z.testzip()is None",
        "    else:",
        "     assert target in "+repr(['A:\\documents\\PyLib\\'+n for n in PYTHON_LIBRARIES]),
        "     assert payload.startswith(b'*TIMLP') and payload[-22:-18]==b'TIPD'"])
    end = "  if cli.create:\n   ok(0x104caac8,0);ok('plb_sync');"
    after = "  library_capacity('after_library_import_or_readback')\n" + end
    count = "len(result.get('files',[]))==2"
    for old, new in ((before, inserted), (archive_check, library_check), (end, after),
                     (count, "len(result.get('files',[]))==7")):
        require(source.count(old) == 1, 'unique original library import anchor required')
        source = source.replace(old, new)
    compile(source, '<derived-original-library-import>', 'exec')
    return source


def validate_phase(result, profile, phase, sectors):
    require(profile['schema'] in (PYTHON_SCHEMA, SAMPLES_OFF_SCHEMA) and
            phase in ('create','reopen'), 'library phase identity')
    calls = result['calls']
    directories = result['library_directories']
    require([x['path'] for x in directories] == (DIRECTORIES if phase == 'create' else []),
            'exact native directory-create sequence required')
    for row in directories:
        c = calls[row['call_index']]
        require(c['entry'] == hex(MKDIR) and c['args'] == [0x30007a00] and c['return'] == 0 and
                c['completed'] and c['ABI_preserved'] and c['error'] is None and c['mode'] == 16,
                'original mkdir failed')
    capacities = result['library_capacity']
    require([x['phase'] for x in capacities] == ['before_library_import_or_readback','after_library_import_or_readback'],
            'both native capacity observations required')
    from si34_inner_capacity import decode_output, ARGS, API
    for row in capacities:
        c = calls[row['call_index']]
        require(c['entry'] == hex(API) and c['args'] == ARGS and c['return'] == 0 and
                c['completed'] and c['ABI_preserved'] and c['error'] is None and c['mode'] == 16,
                'original capacity call failed')
        value = decode_output(bytes.fromhex(row['output_hex']))
        require(value == row['decoded'] and value['reported_total_clusters']*value['cluster_bytes'] == sectors*2048,
                'native capacity output/geometry differs')
    if phase == 'reopen':
        require(capacities[0]['decoded'] == capacities[1]['decoded'], 'readonly capacity changed')
    else:
        require(capacities[1]['decoded']['reported_available_clusters'] < capacities[0]['decoded']['reported_available_clusters'],
                'fresh import did not consume native allocation')

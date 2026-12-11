"""Observe real original FILE/SEM line reads; never emulate a stdio return."""
import hashlib
import struct
from si34_sample_copy_leaf import call_ok, code_ranges, file_pointer

PATH, MODE, BUFFER, SIZE, GUARD = 0x30007b00, 0x30007a60, 0x30008000, 256, 16
ENTRIES = {'open': 0x104245bc, 'fgets': 0x10424208, 'trim': 0x1002dab8,
           'feof': 0x104240a8, 'ferror': 0x104240d8, 'close': 0x1042403c}
OBSERVE = tuple(sorted(set(ENTRIES.values()) | {0x10424e94, 0x104286a4,
    0x10428880, 0x10493388, 0x10429b58}))
FORBIDDEN = (0x1002dccc, 0x1002dadc, 0x1002e1bc, 0x10a3eff0,
             0x1049574c, 0x104cad58, 0x104bb550, 0x104c6a14)

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

def expected_lines(payload):
    need(payload == b'\n' or (len(payload) == 657 and hashlib.sha256(payload).hexdigest()==
         '5417254705a5185d45e3cbe13ffd03f19f9f55e2c8c4b903f42a005ce7bfdaa0'),
         'only two exact source list identities')
    lines = payload.splitlines(keepends=True)
    need(lines and b''.join(lines) == payload and all(x.endswith(b'\n') and
         b'\r' not in x and b'\0' not in x and len(x) < SIZE for x in lines),
         'bounded exact LF-terminated source lines')
    need(len(lines) == (1 if payload == b'\n' else 32), 'exact original record count')
    return lines

def live_allocations(state):
    freed = set(state['frees'])
    return [r for r in state['allocations'] if r['address'] not in freed]

def run_leaf(u, call, state, raw, payload, native_sem):
    """Only ABI input buffers are written; original fopen owns the real FILE."""
    lines = expected_lines(payload)
    proof = code_ranges(raw)
    for r in proof:
        need(bytes(u.mem_read(r['start'], r['end']-r['start'])) ==
             raw[r['start']-0x10000000:r['end']-0x10000000], 'original code changed')
    record = dict(schema='si34-native-sample-stdio-comparison-leaf/1',
        source=identity(payload), path='H:/copysamples', mode='r', calls=[], lines=[],
        code_ranges=proof, closed=False, close_attempted=False, failure=None,
        unsafe_to_resume=False, guards=[], FILE_observations=[], passed=False,
        actual_IO_error=False, whole_copy_or_GUI=False)
    state['sample_stdio_comparison'] = record
    fp = None
    safe = True
    record['registry_before'] = native_sem.registry()
    record['allocations_before'] = live_allocations(state)
    record['FD_slots_before'] = bytes(u.mem_read(0x114cb29c, 200)).hex()
    u.mem_write(PATH, b'H:/copysamples\0'); u.mem_write(MODE, b'r\0')
    u.mem_write(BUFFER-GUARD, b'\x6d'*GUARD+b'\xa5'*SIZE+b'\x6d'*GUARD)

    def invoke(role, *args):
        nonlocal safe
        safe = False
        index = len(state['calls'])
        attempt = dict(role=role, index=index, entry=ENTRIES[role], args=list(args))
        record['pending_call'] = attempt
        row = call(ENTRIES[role], *args)
        record['calls'].append(attempt)
        call_ok(row)
        need(state['native_call_safe'] is True, 'native call latch remains unsafe')
        safe = True
        record['pending_call'] = None
        guard = dict(before=bytes(u.mem_read(BUFFER-GUARD, GUARD)).hex(),
                     after=bytes(u.mem_read(BUFFER+SIZE, GUARD)).hex())
        record['guards'].append(guard)
        need(guard == dict(before=(b'\x6d'*GUARD).hex(), after=(b'\x6d'*GUARD).hex()),
             'caller buffer canary')
        return row['return']

    def observe(stage):
        b = bytes(u.mem_read(fp, 76))
        record['FILE_observations'].append(dict(stage=stage, bytes_hex=b.hex(),
            flags=struct.unpack_from('<I', b, 12)[0]))

    try:
        value = invoke('open', PATH, MODE)
        need(file_pointer(value), 'original fopen did not produce a bounded FILE')
        fp = value; record['FILE_pointer'] = fp; observe('opened')
        need(invoke('feof', fp) == 0 and invoke('ferror', fp) == 0, 'initial FILE flags')
        for index, line in enumerate(lines):
            u.mem_write(BUFFER, b'\xa5'*SIZE)
            need(invoke('fgets', BUFFER, SIZE, fp) == BUFFER, 'original fgets early NULL')
            actual = bytes(u.mem_read(BUFFER, SIZE))
            need(actual == line+b'\0'+b'\xa5'*(SIZE-len(line)-1), 'native line bytes')
            invoke('trim', BUFFER, SIZE)  # No promise about original trim's r0.
            trimmed = bytes(u.mem_read(BUFFER, SIZE))
            expected = bytearray(actual); expected[len(line)-1] = 0; expected[-1] = 0
            need(trimmed == expected, 'original trim bytes')
            record['lines'].append(dict(index=index, raw_hex=actual.hex(), trimmed_hex=trimmed.hex()))
        observe('after_lines')
        before_eof = bytes(u.mem_read(BUFFER, SIZE))
        need(invoke('fgets', BUFFER, SIZE, fp) == 0, 'terminal fgets must return NULL')
        record['buffer_before_EOF'] = before_eof.hex()
        record['buffer_after_EOF'] = bytes(u.mem_read(BUFFER, SIZE)).hex()
        record['EOF_return'] = invoke('feof', fp)
        record['error_return'] = invoke('ferror', fp)
        record['actual_IO_error'] = bool(record['error_return'] & 0x200)
        observe('after_EOF')
        need(record['EOF_return'] == 16 and record['error_return'] == 0,
             'NULL must be native clean EOF, not an I/O error')
    except BaseException as error:
        record['failure'] = dict(type=type(error).__name__, message=str(error))
    finally:
        if fp is not None:
            if safe and state.get('native_call_safe') is True and not state.get('error') and not state.get('invalid'):
                record['close_attempted'] = True
                try: record['closed'] = invoke('close', fp) == 0
                except BaseException as error: record['close_error'] = repr(error)
            else:
                record['unsafe_to_resume'] = True
        record['registry_after'] = native_sem.registry()
        record['allocations_after'] = live_allocations(state)
        record['FD_slots_after'] = bytes(u.mem_read(0x114cb29c, 200)).hex()
        record['FILE_freed'] = fp in state['frees'] if fp is not None else False
    try:
        record['validation'] = validate(state, raw, payload)
        record['passed'] = True
    except BaseException as error:
        record['validation_error'] = repr(error)
    return record

def validate(state, raw, payload):
    """Recompute the actual call protocol and all observed output bytes."""
    r = state['sample_stdio_comparison']; lines = expected_lines(payload)
    need(r['schema'] == 'si34-native-sample-stdio-comparison-leaf/1' and
         r['source'] == identity(payload) and r['path'] == 'H:/copysamples' and r['mode'] == 'r' and
         r['code_ranges'] == code_ranges(raw), 'exact leaf input and code')
    fp = r['FILE_pointer']; need(file_pointer(fp), 'bounded FILE')
    sequence = [('open', [PATH, MODE], fp), ('feof', [fp], 0), ('ferror', [fp], 0)]
    for unused in lines:
        sequence += [('fgets', [BUFFER, SIZE, fp], BUFFER), ('trim', [BUFFER, SIZE], None)]
    sequence += [('fgets', [BUFFER, SIZE, fp], 0), ('feof', [fp], 16),
                 ('ferror', [fp], 0), ('close', [fp], 0)]
    refs = r['calls']; calls = state['calls']
    need(len(refs) == len(sequence), 'complete native protocol')
    indexes = [x['index'] for x in refs]
    need(all(type(x) is int for x in indexes) and indexes == list(range(indexes[0], indexes[0]+len(refs))) and
         indexes[-1] == len(calls)-1, 'contiguous terminal calls')
    for ref, (role, args, value) in zip(refs, sequence):
        need(ref == dict(role=role, index=ref['index'], entry=ENTRIES[role], args=args), 'exact call role')
        row = calls[ref['index']]; call_ok(row)
        need(row['entry'] == hex(ENTRIES[role]) and list(row['args']) == args and
             (value is None or row['return'] == value), 'original call result')
        need(type(row['generation_before']) is int and row['generation_before'] == row['generation_after'] and
             type(row['trace_start']) is int and type(row['trace_end']) is int and
             row['trace_start'] <= row['trace_end'], 'readonly call interval')
    need(len(r['lines']) == len(lines), 'all source lines observed')
    for index, (observed, line) in enumerate(zip(r['lines'], lines)):
        actual = line+b'\0'+b'\xa5'*(SIZE-len(line)-1)
        trimmed = bytearray(actual); trimmed[len(line)-1] = 0; trimmed[-1] = 0
        need(observed == dict(index=index, raw_hex=actual.hex(), trimmed_hex=trimmed.hex()), 'line/trim evidence')
    need(r['buffer_before_EOF'] == r['buffer_after_EOF'] == r['lines'][-1]['trimmed_hex'], 'terminal buffer unchanged')
    need(r['EOF_return'] == 16 and r['error_return'] == 0 and r['actual_IO_error'] is False, 'clean EOF')
    need(len(r['guards']) == len(refs) and all(x == dict(before=(b'\x6d'*GUARD).hex(),
         after=(b'\x6d'*GUARD).hex()) for x in r['guards']), 'all canary observations')
    need([x['stage'] for x in r['FILE_observations']] == ['opened', 'after_lines', 'after_EOF'], 'FILE stages')
    for f in r['FILE_observations']:
        b = bytes.fromhex(f['bytes_hex'])
        need(len(b) == 76 and f['flags'] == struct.unpack_from('<I', b, 12)[0], 'FILE extent/flags')
    need(r['FILE_observations'][0]['flags'] & 0x210 == 0 and
         r['FILE_observations'][-1]['flags'] & 0x210 == 0x10, 'native flag progression')
    need(r['closed'] is True and r['close_attempted'] is True and r['failure'] is None and
         r.get('pending_call') is None and not r.get('close_error') and r['unsafe_to_resume'] is False and
         r['FILE_freed'] is True, 'complete safe close and FILE release')
    need(r['registry_before'] == r['registry_after'] and r['allocations_before'] == r['allocations_after'] and
         r['FD_slots_before'] == r['FD_slots_after'], 'FILE/SEM/descriptor/allocation ownership returns to baseline')
    need(r['whole_copy_or_GUI'] is False, 'scope')
    return dict(lines=len(lines), bytes=len(payload), fgets_calls=len(lines)+1, clean_EOF=True,
                ferror=0, FILE_closed_freed=True, ownership_restored=True, whole_copy_or_GUI=False,
                actual_IO_error_coverage=False, allocation_failure_coverage=False)

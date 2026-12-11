#!/usr/bin/env python3
"""Read actual gateway/private RAM dumps without treating logs as memory proof."""
import hashlib
import struct
from pathlib import Path
from si34_resident_state import inspect_private_state

STATS = ('initialized', 'mounted', 'busy', 'fault', 'last_sequence', 'calls',
         'reads', 'writes', 'syncs', 'lower_calls', 'lower_completed_sectors',
         'allocation_calls', 'allocation_failures', 'heap_live', 'heap_peak',
         'heap_blocks', 'heap_blocks_peak', 'locks_live', 'locks_peak', 'diagnostics')


def inspect_resident(runtime, directory, summary, events, prior=None, storage_requests=None,
                     physical_evidence=None):
    directory = Path(directory)
    physical = runtime.get('physical_backend') is True
    result = dict(schema='si3-resident-endpoint/1', passed=False, failures=[],
                  full_static_dependency_closure=False, physical_storage_backend=physical)
    failures = result['failures']
    try:
        shared = (directory / 'module.ram.bin').read_bytes()
        private = (directory / 'resident.ram.bin').read_bytes()
        start, end = runtime['reserved_start'], runtime['reserved_end']
        if len(shared) != 0x4000 or len(private) != end - start:
            raise ValueError('incomplete RAM dump')
        symbols = runtime['symbols']

        def gateway_word(name):
            address = symbols[name]
            if not 0x11538000 <= address <= 0x1153BFFC:
                raise ValueError('gateway symbol outside shared region: ' + name)
            return struct.unpack_from('<I', shared, address - 0x11538000)[0]

        gateway = {key: gateway_word('pnsg_' + key)
                   for key in ('calls', 'ready', 'busy', 'fault', 'closed', 'last_op', 'last_lba')}
        result['gateway'] = gateway
        for key in ('busy', 'fault', 'closed'):
            if gateway[key] != 0:
                failures.append('gateway ' + key + ' is nonzero at runnable endpoint')
        if not gateway['ready'] or gateway['calls'] < 2:
            failures.append('resident service initialization and actual call not demonstrated')

        page_map = {row['va']: row for row in runtime['physical_pages']}

        def service_bytes(address, count):
            data = bytearray()
            while count:
                row = page_map[address & ~4095]
                if not row.get('mapped'):
                    raise ValueError('requested service bytes are not mapped')
                length = min(count, 4096 - (address & 4095))
                offset = row['pa'] - start + (address & 4095)
                if offset < 0 or offset + length > len(private):
                    raise ValueError('service physical page outside reservation')
                data.extend(private[offset:offset + length])
                address += length
                count -= length
            return bytes(data)

        stats = dict(zip(STATS, struct.unpack('<20I', service_bytes(runtime['service_symbols']['pnr_stats'], 80))))
        result['service'] = stats
        if stats['initialized'] != 1 or stats['mounted'] != 1 or stats['busy'] or stats['fault']:
            failures.append('resident service not live and quiescent at endpoint')
        if stats['reads'] < 1 or stats['lower_calls'] < 1:
            failures.append('actual resident file and lower-media reads not demonstrated')
        if physical:
            names = ('state', 'failure_stage', 'fim', 'fml', 'vbf',
                     'capacity_bytes', 'sectors', 'syncs', 'format_denials')
            values = struct.unpack('<9I', service_bytes(runtime['service_symbols']['pnr_physical31_stats'], 36))
            physical_stats = dict(zip(names, values))
            result['physical_service'] = physical_stats
            # Original VBF exposes a pointer to its global handle slot, not
            # the heap object directly. Disk0 uses the retained writable slot
            # 0x10b22ca8; the slot's target is allocated by our private heap.
            # FIM/FML return direct heap handles. Keep both levels explicit.
            vbf_slot = physical_stats['vbf']
            vbf_target = struct.unpack('<I', service_bytes(vbf_slot, 4))[0]
            result['physical_VBF_handle'] = dict(slot=vbf_slot, target=vbf_target)
            slot_page = page_map.get(vbf_slot & ~4095, {})
            if runtime.get('physical_admission_version') == 2:
                private_state = inspect_private_state(runtime, private, service_bytes, stats)
                result['private_state'] = private_state
                if not private_state['passed']:
                    failures.extend(private_state['failures'])
                allocated = private_state.get('heap', {}).get('allocated_payload_starts', [])
                if any(pointer not in allocated for pointer in
                       (physical_stats['fim'], physical_stats['fml'], vbf_target)):
                    failures.append('physical handle does not name a live allocated payload start')
            if (physical_stats['state'] != 1 or physical_stats['failure_stage'] or
                    physical_stats['format_denials'] or physical_stats['sectors'] != 59008 or
                    physical_stats['capacity_bytes'] != 120930304 or
                    vbf_slot != 0x10B22CA8 or 'w' not in slot_page.get('permissions', '') or
                    not 0x11000000 <= vbf_target < 0x110FB000 or
                    any(not 0x11000000 <= physical_stats[k] < 0x110FB000 for k in ('fim', 'fml'))):
                failures.append('original FIM/FML/VBF state or geometry is not live and bounded')
            if not isinstance(physical_evidence, dict) or physical_evidence.get('passed') is not True:
                failures.append('missing independent physical media execution proof')
            result['physical_media_proof'] = physical_evidence
        if stats['heap_live'] > stats['heap_peak'] or stats['heap_peak'] > 768 * 1024:
            failures.append('resident heap accounting exceeds configured arena')
        if stats['locks_live'] > stats['locks_peak'] or stats['locks_peak'] > 128:
            failures.append('resident lock accounting exceeds configured bound')
        canary = runtime['tail_canary']
        offset = canary['address'] - start
        expected = bytes((canary['value'],)) * canary['bytes']
        result['tail_canary_unchanged'] = private[offset:offset + canary['bytes']] == expected
        if not result['tail_canary_unchanged']:
            failures.append('resident reservation tail canary changed')
        if summary.get('ttbr') == runtime['private_ttbr']:
            failures.append('model stopped inside private address space')
        observed = [row for row in events if row.get('kind') == 'si3-gateway-return']
        result['observed_return_events'] = len(observed)
        result['observed_layers'] = sorted({row.get('layer') for row in observed})
        if result['observed_layers'] == ['address-space', 'complete-call']:
            result['segment_service_activity'] = 'observed-native-calls'
        elif not observed and prior is not None:
            # A pure UI/calculation segment can legitimately make no storage
            # calls. Admit it only through an already verified snapshot/media
            # pair and exact unchanged gateway AND private RAM, with zero
            # lower requests. Never inherit call/performance evidence as if
            # it had been observed in this segment.
            previous = prior.get('resident_checks', {})
            pins = prior.get('ram_pins', {})
            same_ram = all(
                isinstance(pins.get(name), dict) and
                pins[name].get('bytes') == len(data) and
                pins[name].get('sha256') == hashlib.sha256(data).hexdigest()
                for name, data in (('module.ram.bin', shared), ('resident.ram.bin', private)))
            idle = (previous.get('passed') is True and same_ram and
                    previous.get('gateway') == gateway and previous.get('service') == stats and
                    type(storage_requests) is int and storage_requests == 0)
            result['segment_service_activity'] = 'unchanged-bound-resident-state' if idle else 'unproven'
            result['no_service_call_proof'] = dict(exact_ram_unchanged=same_ram,
                zero_lower_requests=type(storage_requests) is int and storage_requests == 0,
                prior_endpoint_passed=previous.get('passed') is True)
            if not idle:
                failures.append('missing gateway observations without exact bound idle-state proof')
        else:
            failures.append('missing independent observations of both gateway layers')
        if any(row.get('state_restored') is not True or row.get('result') != 0 for row in observed):
            failures.append('gateway state restoration or call result failed')
        # Timings are interpreter guest measurements, not hardware estimates.
        result['sampled_guest_cost'] = {
            layer: dict(samples=len(rows), instructions=sum(row['guest_instructions'] for row in rows),
                        guest_ns=sum(row['guest_ns'] for row in rows))
            for layer in result['observed_layers']
            for rows in [[row for row in observed if row.get('layer') == layer]]}
    except (OSError, ValueError, KeyError, TypeError, struct.error) as error:
        failures.append('resident endpoint inspection failed: ' + str(error))
    result['passed'] = not failures
    return result

#!/usr/bin/env python3
"""Compare pinned ordinary LOGFS endpoints without executing a guest or reading media.

Counts refer to explicit parent-chain intervals. NAND operation completions,
PNSC transactions and time spent in UI segments are never interchangeable.
"""
import argparse
import json
from pathlib import Path
import struct
import zlib
from observe_si34_logfs_endpoint import nand_counts, pin, require

ROOT = Path(__file__).resolve().parents[1]


def identity(item):
    return item['bytes'], item['sha256']


class Evidence:
    def __init__(self): self.inputs = {}

    def capture(self, path, expected=None):
        current = pin(path)
        require(expected is None or current == expected, 'input pin differs: '+str(path))
        self.inputs[str(path)] = current
        return current

    def read(self, path, expected=None):
        self.capture(path, expected)
        return json.loads(Path(path).read_text())

    def observation(self, path):
        data = self.read(path)
        require(data['schema'] == 'si34-ordinary-native-LOGFS-endpoint/1' and data['passed'], 'endpoint observer required')
        for item in [*data['inputs'], data['tool']]: self.capture(item['path'], item)
        service, tx = data['resident_service'], data['PNSC_transaction']
        require(service['initialized'] == service['mounted'] == 1 and
                not(service['busy'] or service['fault'] or service['allocation_failures']) and
                (tx['state'],tx['busy'],tx['service_state'],tx['last_core_error']) == (1,0,2,0), 'unhealthy resident endpoint')
        return data

    def interval(self, final, before):
        """Count (before, final], verifying every accepted parent edge by content identity."""
        stop = pin(before); self.capture(before, stop); path = Path(final); rows = []; seen = set()
        while identity(pin(path)) != identity(stop):
            require(str(path) not in seen and len(rows) < 128, 'cyclic/too long parent chain')
            seen.add(str(path)); data = self.read(path)
            require(data['schema'] == 'si34-ordinary-lifecycle-segment/1' and data['accepted'] and
                    data['clean'] and data['returncode'] == 0 and data['NAND_audit_complete'], 'unaccepted ancestor')
            parent_pin = data['inputs']['parent']; parent = self.read(parent_pin['path'], parent_pin)
            require(parent['accepted'] and parent['clean'] and parent['returncode'] == 0, 'unaccepted parent')
            require(identity(data['inputs']['snapshot']) == identity(parent['paired_state']['snapshot']) and
                    identity(data['inputs']['nand']) == identity(parent['paired_state']['media']), 'parent state identity differs')
            for key in ('binary','boot1','fixed_time'):
                require(identity(data['inputs'][key]) == identity(parent['inputs'][key]), 'execution fixture changed within interval')
            audit = path.parent/'nand.jsonl'; self.capture(audit); counts = nand_counts(audit)
            require(counts['completed_mutation_events'] == data['commits'] == data['mutation_intents'], 'ancestor NAND totals differ')
            rows.append(dict(result=pin(path), parent=parent_pin, NAND_audit=pin(audit), NAND=counts,
                             guest_ns=data['summary']['guest_elapsed_ns']))
            path = Path(parent_pin['path'])
        rows.reverse()
        return dict(before=stop, final=pin(final), segments=rows,
                    totals={name:sum(row['NAND'][name] for row in rows) for name in
                            ('completed_page_programs','completed_block_erases','completed_mutation_events')},
                    guest_segment_budget_ns=sum(row['guest_ns'] for row in rows),
                    snapshot_and_media_parent_identities_verified=True,
                    historical_media_reconstructed=False,
                    time_is_boot_latency=False)

    def baseline(self, binding_path, container_path):
        binding = self.read(binding_path); storage = binding['storage']; current = self.capture(container_path)
        require(current['bytes'] == storage['file_bytes'] and current['sha256'] == storage['initial_container_sha256'], 'seed container identity differs')
        with Path(container_path).open('rb') as stream:
            header = stream.read(2048)
            def crc_ok(data, offset):
                return struct.unpack_from('<I',data,offset)[0] == zlib.crc32(data[:offset]+bytes(4)+data[offset+4:])
            require(header[:8] == b'PNSTX03\0' and crc_ok(header,52) and
                    header[32:48].hex() == storage['uuid'] and
                    struct.unpack_from('<I',header,20)[0] == storage['sectors'], 'seed header differs')
            records=[]
            for slot in range(2):
                stream.seek(2048+slot*10240); data=stream.read(2048)
                require(len(data)==2048 and data[:8]==b'PNSTJR03' and crc_ok(data,64) and
                        data[48:64]==header[32:48] and not any(data[68:]), 'seed descriptor differs')
                generation, op, txid, lba, count, size, crc=struct.unpack_from('<IIQIIII',data,16)
                require(generation % 2 == slot and op == 1 and 1 <= count <= 4 and
                        size == count*2048 and lba+count <= storage['sectors'], 'seed descriptor fields differ')
                records.append(dict(slot=slot,generation=generation,txid=txid,lba=lba,count=count,payload_crc=crc))
            latest=max(records,key=lambda x:x['generation'])
            stream.seek(4096+latest['slot']*10240); payload=stream.read(latest['count']*2048)
            require(zlib.crc32(payload)==latest['payload_crc'], 'latest seed journal payload differs')
        return dict(container=current,binding=pin(binding_path),records=records,latest=latest,
                    identity={k:storage[k] for k in ('uuid','sectors','transaction_protocol')},
                    existing_seed_binding_reused=True,read_only=True)

    def finish(self):
        require(all(pin(key)==value for key,value in self.inputs.items()), 'report inputs changed')


def transaction_delta(previous, following):
    require(previous['resident_configuration']==following['resident_configuration'], 'resident disk identity differs')
    before, after=previous['PNSC_transaction'],following['PNSC_transaction']
    values={key:after[key]-before[key] for key in ('generation','last_txid')}
    values['successful_resident_writes']=following['resident_service']['writes']-previous['resident_service']['writes']
    require(values['generation']==values['last_txid']==values['successful_resident_writes']>=0, 'transaction progress differs')
    old={row['name']:row for row in previous['directory']}; new={row['name']:row for row in following['directory']}
    require(old.keys()==new.keys(), 'directory membership differs; inspect before comparing size growth')
    values['directory']=[dict(name=name,before_bytes=old[name]['bytes'],after_bytes=new[name]['bytes'],
                              delta_bytes=new[name]['bytes']-old[name]['bytes']) for name in old]
    return values


def report(args):
    evidence=Evidence(); first=evidence.observation(args.first); home=evidence.observation(args.home); later=evidence.observation(args.later)
    baseline=evidence.baseline(args.binding,args.container)
    config=dict(uuid=baseline['identity']['uuid'],protocol=baseline['identity']['transaction_protocol'],sectors=baseline['identity']['sectors'])
    require(all(row['resident_configuration']==config for row in (first,home,later)), 'seed identity differs from native endpoints')
    first_run=evidence.read(first['inputs'][0]['path']); installed=Path(first_run['inputs']['parent']['path'])
    initial=evidence.interval(home['inputs'][0]['path'],installed)
    subsequent=evidence.interval(later['inputs'][0]['path'],home['inputs'][0]['path'])
    initial_tx=home['PNSC_transaction']['generation']-baseline['latest']['generation']
    require(initial_tx==home['PNSC_transaction']['last_txid']-baseline['latest']['txid']==home['resident_service']['writes'], 'initial transaction delta differs')
    initial['PNSC_successful_transactions']=initial_tx
    subsequent['native_progress']=transaction_delta(home,later)
    historical=evidence.read(args.r6_first_summary); relaunch=evidence.read(args.r6_relaunch)
    require(relaunch['model_segment_accepted'] and relaunch['clean_model_segment'] and relaunch['NAND_audit_complete'] and
            relaunch['NAND_commits']==relaunch['NAND_mutation_intents'], 'historical r6 metadata differs')
    for path in (ROOT/'src/stock_container/pnsc_transaction.c', ROOT/'src/resident/resident31.c',Path(__file__)):
        evidence.capture(path)
    evidence.finish()
    return dict(schema='si34-ordinary-LOGFS-progress/1',passed=True,inputs=list(evidence.inputs.values()),
                observations={k:pin(v)for k,v in [('first',args.first),('home',args.home),('later',args.later)]},
                seed_baseline=baseline,first_launch_through_home=initial,home_through_later=subsequent,
                first_endpoint_through_home_native_progress=transaction_delta(first,home),
                historical_r6=dict(firstboot_summary=pin(args.r6_first_summary),firstboot_result=historical['actual_r6_result'],
                    firstboot_full_audit_available=Path(historical['actual_r6_result']['path']).with_name('nand.jsonl').is_file(),
                    relaunch_result=pin(args.r6_relaunch),relaunch_guest_ns=relaunch['summary']['guest_elapsed_ns'],
                    relaunch_NAND_mutation_completions=relaunch['NAND_commits'],
                    relaunch_program_erase_split=None,relaunch_PNSC_transactions=None,
                    relaunch_UI_outcome=relaunch['UI_visual_outcome'],
                    matched_boot_or_restart_benchmark_available=False),
                performance_improvement_claim=False,physical_execution=False,guest_execution=False,
                media_mutated=False,guest_memory_modified=False,
                limits=['Native directory metadata and healthy live service do not independently prove cold media durability or log file contents.',
                        'NAND counts include other filesystems and applications; they are not LOGFS-only or PNSC transaction counts.',
                        'Guest segment budgets include setup, language/font choices and deliberate waits; they are not measured boot latency.',
                        'r6 retained metadata lacks a matching complete endpoint and operation split; no numerical improvement is asserted.',
                        'Restart persistence and four-capacity ordinary lifecycle coverage require separately identified actual endpoints.'])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('first','home','later','binding','container','r6-first-summary','r6-relaunch','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args(); result=report(args)
    with args.output.open('x')as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(report=pin(args.output),first=result['first_launch_through_home']['totals'],
                         later=result['home_through_later']['totals'],transactions=[result['first_launch_through_home']['PNSC_successful_transactions'],
                         result['home_through_later']['native_progress']['generation']])))

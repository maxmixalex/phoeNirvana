#!/usr/bin/env python3
"""Bounded read-only Nest receipts from an actual strict PN0306 v3 endpoint.

No guest calls, directory enumeration, user-file inspection or RAM cache files.
observe_memory reuses RAM/provenance already returned by the strict v3 reader.
One snapshot reports the last direction/result, not a cumulative import/export
history or current battery authorization. It never grants execution admission.
"""
from pathlib import Path
import argparse
import hashlib
import io
import json
import struct
import zlib

BASE=0x10000000
RAM_BYTES=32*1024*1024
REPORT_FIELDS='active direction visited copied conflicts skipped pending source_sequence target_sequence lower_expected lower_calls notice_pending return_ready result lower_status setup_created setup_pending setup_result return_choice admission_refused'.split()
POWER_FIELDS='attempts state raw millivolts conversions_before conversions_after dispatch_status operation_status semaphore_status'.split()
BOOT_FIELDS='magic stage active task original_init_calls original_init_status result lease_status release_status ready_bits_before documents_initialized logger_backing_before expected_lower lower_calls foreign_lower_calls lower_status last_nu_status last_recovery_status native_cursor_active cursor_first_calls cursor_next_calls cursor_close_calls lower_expected_sequence completed terminal_irq_masks terminal_preemption_before'.split()
LEASE_FIELDS='active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex table_mutex handle drive_acquired owner_entered list_acquired preemption_changed open_files release_fault stage native_status result readonly_entry readonly_owner observed_readonly_entries log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred'.split()
HEADER_ABI={
 'pn_nest_retained.h':'c91ec9d94bbbb20de2b25da01fa1fbe1b9ca04230d797636c3d488741ccd3573',
 'pn_nest_native_cm24.h':'89d0bc40c3de00ac0fe19877e6582e596fe968247d000306447633d0421ce0e3',
 'cm24_native_battery.h':'e416b3050e4ea168874896b96455d735538efe1ebe24841ffc995f77e81a4bdf',
 'cm24_boot_recover.h':'324b746ec5f6203a390ea7c2ba9c7068cdf4d155195596d04996a47cae72c8f4',
 'cm24_namespace.h':'1782b23b013a11eaaa2defe0c9da817f735268f7edb0b7e708e43180d3e9cdb4'}
RESULTS={0:'ok',1:'absent',2:'pending_durability',3:'cancelled',4:'low_or_unverified_power',
 -6101:'invalid',-6102:'io',-6103:'busy',-6104:'conflict',-6105:'corrupt',
 -6106:'unsupported',-6107:'no_space',-6108:'no_memory',-6109:'limit'}

def require(ok,message):
    if not ok:raise ValueError(message)

def pin(path):
    p=Path(path)
    with p.open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p.resolve()),bytes=p.stat().st_size,sha256=digest)

def checked(record):
    require(pin(record['path'])==record,'changed input: '+record['path'])
    return Path(record['path'])

def fields(data,names,signed=()):
    require(len(data)==4*len(names),'receipt ABI length differs')
    result=dict(zip(names,struct.unpack('<'+'I'*len(names),data)))
    for key in signed:
        if result[key]&0x80000000:result[key]-=0x100000000
    return result

def fixed_string(data,zero_tail=True):
    require(len(data)==256 and 0 in data,'bounded NUL-terminated root required')
    end=data.index(0)
    if zero_tail:require(not any(data[end:]),'nonzero root padding')
    return data[:end].decode('utf-8',errors='strict')

def legal_root(value,queue=False):
    if not value.startswith('A:\\')or not value.endswith('\\'):return False
    parts=value[3:-1].split('\\')
    if not parts or any(not p or p in ('.','..')or p[-1]in'. 'or
        any(ord(c)<32 or ord(c)==127 or c in '/:*?"<>|'for c in p)for p in parts):return False
    return not queue or parts[-1]=='nest'

def retained_receipt(data,epoch):
    require(len(data)==576,'retained Nest receipt ABI differs')
    outer=struct.unpack_from('<8I',data);inner=data[32:];words=struct.unpack_from('<8I',inner)
    outer_crc=zlib.crc32(data[:24]+bytes(8)+data[32:])
    inner_crc=zlib.crc32(inner[:24]+bytes(8)+inner[32:])
    try:
        queue=fixed_string(inner[32:288]);docs=fixed_string(inner[288:544])
        roots=legal_root(queue,True)and legal_root(docs)and queue.lower().startswith(docs.lower())
    except (ValueError,UnicodeError):queue='';roots=False
    outer_valid=outer[:4]==(0x434e4e50,1,576,epoch)and epoch==83 and not outer[5]and\
        outer[4]==words[6]and outer[6]==outer_crc and outer[7]==(0x434e4e50^outer_crc)
    inner_valid=words[:6]==(0x524e4e50,1,544,0x700,0x102dc6b0,1)and\
        words[6]==inner_crc and words[7]==(0x524e4e50^inner_crc)
    return dict(valid=bool(outer_valid and inner_valid and roots),envelope_valid=bool(outer_valid),
        handoff_valid=bool(inner_valid),roots_legal=bool(roots),epoch=outer[3],
        queue_path=queue if roots else None,all_zero=not any(data))

class Memory:
    def __init__(self,data,rows):
        require(len(data)==RAM_BYTES,'exact 32 MiB in-memory endpoint required')
        self.data=memoryview(data);self.pages={}
        for row in rows:
            va,pa=row['va'],row['pa']
            require(row['bytes']==4096 and not(va&4095 or pa&4095)and row['mapped']is True,
                    'resident page extent differs')
            require(va not in self.pages,'duplicate resident virtual page')
            self.pages[va]=pa
    def read(self,address,size):
        require(type(address)is int and type(size)is int and 0<=size<=65536 and
                BASE<=address<=BASE+len(self.data)-size,'bounded project receipt read required')
        return bytes(self.data[address-BASE:address-BASE+size])
    def resident(self,address,size):
        require(0<=size<=65536,'bounded resident receipt required');out=bytearray()
        while size:
            page=address&~4095;require(page in self.pages,'unmapped resident object')
            count=min(size,4096-(address-page));out+=self.read(self.pages[page]+address-page,count)
            address+=count;size-=count
        return bytes(out)

class Image:
    def __init__(self,record):
        from elftools.elf.elffile import ELFFile
        self.pin=record;self.elf=ELFFile(io.BytesIO(checked(record).read_bytes()))
        require(self.elf.elfclass==32 and self.elf.little_endian and self.elf['e_machine']=='EM_ARM','ARM32 LE ELF required')
    def object(self,name,size):
        rows=self.elf.get_section_by_name('.symtab').get_symbol_by_name(name)or[]
        if name=='api.0':rows=[s for s in rows if s['st_size']==size]
        require(len(rows)==1 and rows[0]['st_size']==size and rows[0]['st_info']['type']=='STT_OBJECT',
                'exact ELF object ABI required: '+name)
        return rows[0]['st_value']
    def readonly(self,read,omit=(),patches=()):
        total=0
        for segment in self.elf.iter_segments():
            if segment['p_type']!='PT_LOAD'or segment['p_flags']!=5:continue
            address=segment['p_vaddr'];expected=bytearray(segment.data());actual=bytearray(read(address,len(expected)))
            for patch in patches:
                offset=patch['address']-address
                require(0<=offset<=len(expected)-4 and expected[offset:offset+4]==bytes.fromhex(patch['before']),
                        'runtime configuration patch differs from ELF')
                expected[offset:offset+4]=bytes.fromhex(patch['after'])
            for lo,hi in omit:
                if address<=lo<hi<=address+len(expected):
                    expected[lo-address:hi-address]=actual[lo-address:hi-address]
            require(actual==expected,'live readonly ELF bytes differ');total+=len(expected)
        require(total>0,'no readonly code verified');return total

def module(runtime,identifier):
    rows=[r for r in runtime['native_modules']if r['id']==identifier]
    require(len(rows)==1,'one exact native module required: '+identifier)
    record=rows[0]['manifest'];return json.loads(checked(record).read_text()),record

def abi_headers(manifest,names):
    for name in names:
        rows=[x for x in manifest['sources']if Path(x['path']).name==name]
        require(len(rows)==1 and rows[0]['sha256']==HEADER_ABI[name],'unreviewed receipt header ABI: '+name)
        checked(rows[0])

def inspect_memory(data,runtime_path):
    """Decode exact project objects; caller supplies actual or labeled synthetic RAM."""
    from si34_nest_layout import verify_mapping,PRIMARY_START
    runtime_pin=pin(runtime_path);r=json.loads(Path(runtime_path).read_text())
    require(r.get('nest_gateway')is True and r['resident_reservation_kib']==1852 and
            r.get('diagnostic_only')is False,'complete Nest runtime required')
    verify_mapping(r['physical_pages'],r['capsule_page_banks'],PRIMARY_START,r['reserved_end'])
    m=Memory(data,r['physical_pages'])
    require(struct.unpack('<I',m.read(0x1042ae90,4))[0]==r['reserved_end'],'runtime first-free differs')
    require(hashlib.sha256(m.read(r['private_ttbr'],r['table_bytes'])).hexdigest()==r['table_sha256'],
            'actual private page table differs')
    nest,np=module(r,'native-nest-cm24-v1');boot,bp=module(r,'native-boot-recovery-cm24-v1')
    require(nest.get('native_capacity_preflight')is True and nest.get('native_battery_adapter')is True and
            boot['nest_module']==np,'final capacity/power/boot binding required')
    abi_headers(nest,['pn_nest_native_cm24.h','cm24_native_battery.h','cm24_namespace.h'])
    abi_headers(boot,['cm24_boot_recover.h'])
    ni,bi=Image(nest['elf']),Image(boot['elf'])
    verified={'nest_bytes':ni.readonly(m.read),'boot_bytes':bi.readonly(m.read)}
    for patch in boot['patches']:
        require(m.read(patch['address'],4)==bytes.fromhex(patch['after']),'ordinary boot hook differs')
    from build_si34_nest import check_gateway_image
    check_gateway_image(data,nest)
    report=fields(m.read(ni.object('pnnest_native_cm24',80),80),REPORT_FIELDS,
        ('result','lower_status','setup_result','return_choice'))
    power=fields(m.read(ni.object('pncm_power_last',36),36),POWER_FIELDS,
        ('dispatch_status','operation_status','semaphore_status'))
    boot_address=bi.object('pnbr_cm24',2744)
    boot_fields=fields(m.read(boot_address,104),BOOT_FIELDS,
        ('original_init_status','result','lease_status','release_status','lower_status','last_nu_status','last_recovery_status','terminal_preemption_before'))
    lease=fields(m.read(boot_address+104,124),LEASE_FIELDS,('native_status','result'))
    authority=r['nest_authority'];ri=Image(authority['symbol_pin']['resident_elf'])
    retained=None
    if nest.get('retained_handoff'):
        abi_headers(nest,['pn_nest_retained.h'])
        slot=boot.get('retained_handoff');require(slot and all(slot[k]==nest['retained_handoff'][k]
            for k in ('address','bytes','epoch')),'Nest/Boot retained layout differs')
        require(bi.object('pnbr_nest_handoff',576)==slot['address']==0x116d3dc0,
                'retained slot is not the exact Boot-owned object')
        retained=retained_receipt(m.read(slot['address'],576),authority['epoch'])
    configuration=ri.object('pnr_configuration',56)
    patches=r['configuration_patches']
    require([(x['field'],x['address'])for x in patches]==
            [('request_ptr',configuration+48),('payload_ptr',configuration+52)],'only exact shared pointer patches allowed')
    verified['resident_bytes']=ri.readonly(m.resident,[(configuration+24,configuration+48)],patches)
    config=struct.unpack('<14I',m.resident(configuration,56))
    require(config[:6]==(0x33524e50,1,0x11538000,0x1153c000,r['outer_sectors'],authority['epoch'])and
            config[10]==1 and config[11]in(8192,16384,24576,32768),'resident bound configuration differs')
    layout=struct.unpack('<5I',m.resident(ri.object('pnr_nest_layout',20),20))
    require(layout==(528,1892,2672,1324,1324),'resident Nest layout differs')
    av=ri.object('pnr_nest_authority',528)
    require(av==authority['private_va']and m.pages[av&~4095]+(av&4095)==authority['physical'],'authority mapping differs')
    raw=m.resident(av,528);header=struct.unpack_from('<4I',raw)
    try:queue=fixed_string(raw[16:272]);docs=fixed_string(raw[272:528])
    except (ValueError,UnicodeError):queue=docs=''
    roots_legal=legal_root(queue,True)and legal_root(docs)and queue.lower().startswith(docs.lower())
    source=fields(m.resident(ri.object('pnr_nest_source',1892),36),
        'api lease owner epoch busy faulted last_sequence opened closed'.split())
    destination=fields(m.resident(ri.object('pnr_nest_destination',2672),56),
        'api lease owner epoch busy state last_sequence serial total written verified fd native_status close_attempted'.split(),('fd','native_status'))
    source_root=m.resident(ri.object('pnr_nest_source',1892)+36,256)
    destination_root=m.resident(ri.object('pnr_nest_destination',2672)+56,256)
    queue_policy=ri.elf.get_section_by_name('.symtab').get_symbol_by_name('pnr_nest_destination_queue')or[]
    if queue_policy:
        require(struct.unpack('<I',m.resident(ri.object('pnr_nest_destination_queue',4),4))[0]==1,
                'unknown resident destination root policy')
    expected_destination=raw[16:272]if queue_policy else raw[272:528]
    header_valid=header==(0x414e4e50,1,authority['epoch'],528)
    host=dict(authority_header_valid=header_valid,roots_legal=roots_legal,
        source_enabled=bool(header_valid and roots_legal and source['api']==ri.object('api.0',32)and
            source['epoch']==authority['epoch']and source_root==raw[16:272]),
        destination_enabled=bool(header_valid and roots_legal and destination['api']==ri.object('api.0',48)and
            destination['epoch']==authority['epoch']and destination_root==expected_destination),
        destination_root_policy='launcher_queue'if queue_policy else 'historical_host_documents',
        queue_path=queue if roots_legal else None,
        source={k:v for k,v in source.items()if k not in('api','lease','owner')},
        destination={k:v for k,v in destination.items()if k not in('api','lease','owner')})
    host['destination']['state_name']={0:'idle',1:'writing',2:'verifying',3:'sealed',
        4:'published_verify',5:'complete',6:'retained',7:'fault'}.get(destination['state'],'invalid')
    require(report['direction']in(0,1,2)and power['state']in range(5),'invalid project state enum')
    cache=struct.unpack('<I',m.read(0x113cc0d0,4))[0]
    power.update(state_name=['unknown','normal','low','critical','busy'][power['state']],
        conversion_delta=(power['conversions_after']-power['conversions_before'])&0xffffffff,
        class4_cache_expected=cache==0x10c58410,class4_cache_missing=cache==0,
        native_ready=struct.unpack('<I',m.read(0x10c5841c,4))[0]if cache==0x10c58410 else None,
        native_driver_initialized=struct.unpack('<I',m.read(0x114fb658,4))[0],
        native_errors=struct.unpack('<I',m.read(0x114fb694,4))[0],
        native_conversion_count=struct.unpack('<I',m.read(0x114fb698,4))[0],
        freshness_from_snapshot_qualified=False)
    # Setup can stop after the Documents root or first directory. Retrying
    # writes a shorter NUL-terminated prefix without clearing its old suffix.
    guest_queue=fixed_string(m.read(ni.object('guest_root',256),256),zero_tail=False)
    own_queue=guest_queue.startswith('/')and guest_queue.endswith(('/nest','/phoeNirvana'))
    if own_queue:
        require(all(p and p not in ('.','..')and not any(ord(c)<32 or c in '\\:'for c in p)
                    for p in guest_queue[1:].split('/')),'unexpected project queue path')
    # Exclude task pointers, paths/buffers containing user file names, and all
    # unbounded native lists. The report is last-call state, not event history.
    boot_view={k:v for k,v in boot_fields.items()if k not in('task','logger_backing_before')}
    boot_view['stage_name']={0:'not_recorded',1:'original_init',2:'namespace_acquire',
        3:'recovery_and_nest',4:'namespace_release',5:'completed',255:'terminal_stop'}.get(boot_fields['stage'],'invalid')
    if boot.get('nest_post_documents'):
        boot_view['stage_name']={0:'not_recorded',1:'original_init',2:'recovery_namespace_acquire',
            3:'recovery',4:'recovery_namespace_release',5:'recovery_completed',
            6:'nest_with_logger_pause',8:'completed_before_original_UI_control',
            255:'terminal_stop'}.get(boot_fields['stage'],'invalid')
    boot_view['magic_valid']=boot_fields['magic']==0x52424e50
    lease_view={k:lease[k]for k in ('active','handle','open_files','release_fault','stage','native_status','result','teardown_transferred')}
    if boot.get('nest_post_documents'):lease_view['scope']='early_recovery_only; later Nest owns a separate paused-logger lease'
    require(pin(runtime_path)==runtime_pin,'runtime metadata changed during observation')
    return dict(runtime=runtime_pin,nest=np,boot=bp,resident_elf=ri.pin,verified_readonly_bytes=verified,
        last_transfer=dict(report,direction_name={0:'not_recorded',1:'inbound',2:'outbound'}[report['direction']],
            result_name=RESULTS.get(report['result'],'other_native_status')if report['direction']else'not_recorded'),
        guest_queue_path=guest_queue if own_queue else None,
        guest_queue_setup_prefix=bool(own_queue and guest_queue.endswith('/phoeNirvana')),
        host=host,boot_recovery=boot_view,boot_namespace=lease_view,
        power=power,retained_handoff=retained,no_user_documents_enumerated=True,no_user_filenames_read=True,
        no_transfer_history_inferred=True)

def observe_memory(ram,provenance,runtime_path):
    """Reuse the exact RAM and provenance returned by strict v3 read_endpoint."""
    reader=Path(__file__).with_name('read_si34_power_endpoint_v3.py')
    require(provenance['reader']==pin(reader)and provenance['source_schema_verified']=='si34-wfi-stock-segment/3'and
            provenance['source_result_not_transformed']is True and provenance['input_files_unchanged']is True and
            hashlib.sha256(ram).hexdigest()==provenance['state']['RAM_SHA256'],'strict v3 RAM/provenance required')
    checked(provenance['result'])
    result=inspect_memory(ram,runtime_path)
    result.update(schema='si34-nest-endpoint-observation/1',endpoint=provenance['result'],
        strict_reader=provenance['reader'],tool=pin(__file__),guest_execution=False,
        guest_memory_modified=False,physical_execution=False,whole_system_qualified=False)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('run','runtime','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    from read_si34_power_endpoint_v3 import read_endpoint
    ram,unused_sram,provenance=read_endpoint(a.run)
    result=observe_memory(ram,provenance,a.runtime)
    with a.output.open('x')as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=pin(a.output),transfer=result['last_transfer'],
        setup=result['last_transfer']['setup_result'],power=result['power'],host=result['host'])))

if __name__=='__main__':main()

"""Exact CM24 REL capacity observations; never estimate free space from files.

Only the independent read-only component calls this API. No production RAM,
model, mount policy or filesystem format is changed by this module.
"""
import hashlib
import struct

API=0x104caed4
TABLE=0x104cd618
LOWER_RETURN=0x104cafa8
ARENA=0x3000a300
SP=0x303fff00
ARGS=[0,ARENA+4,ARENA+8,ARENA+12,ARENA+16]
RAW_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
SPANS=(
 (TABLE,0x104cd680,'5ced7555d7296dc913ef35e3246d646226caceebf7e0ba7b12d51edbbc969c62'),
 (API,0x104cb0f4,'0e56ce6b1b28bf5aa7063a848f311d61afc29f4dd8c84cb5646497117a962277'),
 (0x104d295c,0x104d29d4,'8b7c515ff5b5f0f480a005f1b5dc2632fc50af0b2b1a1e9f10a2661f90b2bcf7'),
 (0x104dc378,0x104dc47c,'aa8d882ae3dfcb6f222f24df39f49c56775f7534388a377d06c9d75aae2d9305'),
 (0x104e12f8,0x104e13d4,'7250e8bb044e9c94e9df97f48c605fde79ae9efa03b268ad415a0810662b8a63'))

def require(ok,why):
    if not ok:raise ValueError(why)

def contract(raw):
    require(hashlib.sha256(raw).hexdigest()==RAW_SHA,'exact CM24 capacity source required')
    require(struct.unpack_from('<I',raw,TABLE-0x10000000+23*4)[0]==API,'original REL slot23 differs')
    for lo,hi,sha in SPANS:
        require(hashlib.sha256(raw[lo-0x10000000:hi-0x10000000]).hexdigest()==sha,
                'original capacity code span differs')
    return dict(schema='si34-CM24-capacity-contract/1',raw_sha256=RAW_SHA,
        table=TABLE,slot=23,entry=API,lower_return=LOWER_RETURN,
        code_spans=[dict(start=a,end_exclusive=b,sha256=h)for a,b,h in SPANS],
        ABI='int32(uint16 drive,uint8* sectors_per_cluster,uint16* sector_bytes,uint32* available,uint32* total)',
        args=ARGS,output_arena=[ARENA,ARENA+32],stack=SP,
        lower_info_bytes=24,adapter_reserve_clusters=26,
        query_phases=['after_native_mount_before_inventory','after_complete_inventory'],
        new_filesystem_write_permission=False,metadata_allocation_classification=False)

def lower_event(call_index,pc,fp,sp,status,data):
    require(type(call_index)is int and call_index>=0 and pc==LOWER_RETURN and
            fp==SP-4 and sp==SP-0x48 and type(status)is int and 0<=status<1<<32 and len(data)==24,
            'original capacity lower return/ABI differs')
    return dict(call_index=call_index,pc=pc,fp=fp,sp=sp,buffer=fp-0x2c,
                status=status,words=list(struct.unpack('<6I',data)))

def decode_output(data):
    require(len(data)==32,'exact native capacity output size required')
    written={4,8,9,*range(12,20)}
    require(all(value==0xa5 for i,value in enumerate(data)if i not in written),
            'capacity output canary changed')
    spc=data[4];bps=struct.unpack_from('<H',data,8)[0]
    available,total=struct.unpack_from('<2I',data,12)
    require(1<=spc<=128 and spc&(spc-1)==0 and bps in(512,1024,2048,4096)and
            spc*bps<=65536 and 0<=available<=total and total>0,'native capacity geometry/counters invalid')
    return dict(sectors_per_cluster=spc,sector_bytes=bps,cluster_bytes=spc*bps,
                reported_available_clusters=available,reported_total_clusters=total)

def validate(calls,queries,events,blob,sectors):
    require(type(sectors)is int and sectors==8192,'exact inner geometry required')
    require(isinstance(queries,list)and len(queries)==2 and isinstance(events,list)and len(events)==2 and
            len(blob)==64,'exact before/after capacity observations required')
    phases=('after_native_mount_before_inventory','after_complete_inventory')
    rows=[]
    for i,(query,event)in enumerate(zip(queries,events)):
        expected_index=8 if i==0 else len(calls)-1
        require(set(query)=={'phase','call_index','output_hex','lower_event'}and
                query['phase']==phases[i]and type(query['call_index'])is int and
                query['call_index']==expected_index and query['lower_event']==event,
                'capacity phase/call linkage differs')
        call=calls[expected_index]
        require(call['entry']==hex(API)and isinstance(call['args'],list)and
                all(type(a)is int for a in call['args'])and call['args']==ARGS and type(call['return'])is int and
                call['return']==0 and call['completed']is True and call['ABI_preserved']is True and
                call['error']is None and call['mode']==16,'original capacity call did not complete')
        data=blob[32*i:32*i+32]
        require(query['output_hex']==data.hex(),'raw capacity output differs')
        row=decode_output(data)
        require(set(event)=={'call_index','pc','fp','sp','buffer','status','words'}and
                all(type(event[k])is int for k in ('call_index','pc','fp','sp','buffer','status'))and
                isinstance(event['words'],list)and len(event['words'])==6 and
                all(type(w)is int and 0<=w<1<<32 for w in event['words']),
                'native volume-information event malformed')
        require(event==lower_event(expected_index,LOWER_RETURN,SP-4,SP-0x48,0,struct.pack('<6I',*event['words'])),
                'lower capacity event identity differs')
        cluster,total,adjusted,unavailable,unknown_lo,unknown_hi=event['words']
        require(cluster==row['cluster_bytes']and total==row['reported_total_clusters']and
                0<=adjusted<=total and unavailable==total-adjusted and
                row['reported_available_clusters']==max(adjusted-26,0)and
                total*cluster<=sectors*2048,'native lower/public capacity counters disagree')
        row.update(lower_adjusted_available_clusters=adjusted,
            lower_reported_unavailable_clusters=unavailable,
            adapter_withheld_clusters=adjusted-row['reported_available_clusters'],
            lower_unclassified_words=[unknown_lo,unknown_hi])
        rows.append(row)
    # volume+0x80 supplies these two words, but their semantic stability has
    # not been established. Preserve both observations without using them as
    # a capacity-stability condition.
    counters=lambda row:{key:value for key,value in row.items()if key!='lower_unclassified_words'}
    require(counters(rows[0])==counters(rows[1]),'read-only inventory changed native capacity counters')
    r=rows[0];unit=r['cluster_bytes']
    return dict(schema='si34-CM24-mounted-REL-capacity/1',before_inventory=r,after_inventory=rows[1],
        original_API=API,readonly_counts_stable=True,unclassified_words_compared_for_stability=False,
        REL_reported_total_bytes=r['reported_total_clusters']*unit,
        REL_reported_available_bytes=r['reported_available_clusters']*unit,
        lower_adjusted_available_bytes=r['lower_adjusted_available_clusters']*unit,
        adapter_withheld_bytes=r['adapter_withheld_clusters']*unit,
        reported_unavailable_including_adapter_reserve_bytes=(r['reported_total_clusters']-r['reported_available_clusters'])*unit,
        semantics='The lower query already adjusts its count; the adapter then subtracts up to 26 clusters. Neither unavailable count is a physical allocated-block measurement.',
        inner_allocated_payload_bytes=None,filesystem_metadata_bytes=None,total_filesystem_reserved_bytes=None,
        physical_NAND_free_bytes=None,physical_NAND_allocated_bytes=None,
        file_payload_subtracted_to_estimate_free=False,fresh_component_mount_not_live_GUI_RAM=True,
        requires_complete_zero_write_worker_validation=True)

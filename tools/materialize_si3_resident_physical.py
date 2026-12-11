#!/usr/bin/env python3
"""Materialize a completed model delta into a new independent NAND child."""
from pathlib import Path
import argparse,hashlib,json,os,struct
ROOT=Path(__file__).resolve().parents[1]
def pin(p):
    b=p.read_bytes();return dict(path=str(p.resolve()),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--run',type=Path,required=True);a.add_argument('--output',type=Path,required=True)
    v=a.parse_args();run=v.run.resolve();out=v.output.resolve();out.mkdir(parents=True,exist_ok=False)
    result=json.loads((run/'RESULT.json').read_text())
    assert result['component_returned_nonzero'] and result['NAND_input_unchanged'] and result['NAND_audit_complete']
    assert result['stage'] in ('write','write-direct','write-complete','write-flush','install','resident-write')
    ordinary=result.get('ordinary_file')
    if result['stage']=='resident-write':
        assert result['transaction_after']==result['transaction_before']+3
    else:
        assert ordinary['matches'];file_bytes=ordinary['bytes']
        assert isinstance(file_bytes,int) and 0<file_bytes<=128*1024*1024
        assert len(ordinary['expected_sha256'])==64
    before=result['original_NAND'];base=Path(before['path']);assert pin(base)==before
    delta=run/'nand.delta';data=delta.read_bytes();assert data[:8]==b'PNDELTA1'
    page,pages,log,count=struct.unpack_from('<4I',data,8)
    assert (page,pages,log)==(2112,65536,6) and 0<count<=1024
    block_bytes=page<<log;assert len(data)==24+count*(4+block_bytes)
    blocks={};offset=24
    for _ in range(count):
        block=struct.unpack_from('<I',data,offset)[0];offset+=4
        assert block<1024 and block not in blocks
        blocks[block]=data[offset:offset+block_bytes];offset+=block_bytes
    footer=[json.loads(x) for x in (run/'nand.jsonl').read_text().splitlines() if 'delta-export-complete' in x]
    assert len(footer)==1 and footer[0]['dirty_blocks']==count
    child=out/('resident-child.raw' if result['stage']=='resident-write' else 'container-child.raw' if result['stage']=='install' else 'canary-child.raw');h=hashlib.sha256()
    with base.open('rb') as src,child.open('xb') as dst:
        for block in range(1024):
            old=src.read(block_bytes);assert len(old)==block_bytes
            new=blocks.get(block,old);dst.write(new);h.update(new)
        assert not src.read(1);dst.flush();os.fsync(dst.fileno())
    assert pin(base)==before and child.stat().st_ino!=base.stat().st_ino
    manifest=ROOT/'evidence/si2-resource-intervention/cm20-single-r1/plan/fixture/baseline-manifest.json'
    expected=None
    if ordinary:
        rows=json.loads(manifest.read_text());name=ordinary['path']
        assert not any(x['path'].casefold()==name.casefold() for x in rows)
        rows.append(dict(path=name,attr=32,bytes=file_bytes,sha256=ordinary['expected_sha256']))
        rows.sort(key=lambda x:x['path']);expected=out/'expected-manifest.json'
        expected.write_text(json.dumps(rows,indent=2)+'\n')
    report=dict(schema='phoe-si34-physical-model-child/1',base=before,child=pin(child),
        delta=pin(delta),source_result=pin(run/'RESULT.json'),touched_blocks=sorted(blocks),
        source_unchanged=True,independent_inode=True,hardware=False,
        ordinary_file=ordinary,fresh_full_content_verification=False,
        transaction_protocol=result.get('transaction_protocol'),accepted=False,
        known_acceptance_gap=result.get('known_acceptance_gap'),
        expected_manifest=pin(expected) if expected else None,baseline_manifest=pin(manifest),source=pin(Path(__file__)))
    (out/'CHILD.json').write_text(json.dumps(report,indent=2)+'\n');print(out/'CHILD.json')
if __name__=='__main__':main()

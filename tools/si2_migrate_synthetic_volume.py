#!/usr/bin/env python3
"""Copy only a declared independent SI-2 logical fixture into a fresh container.

The source is opened read-only in one SQLite snapshot transaction. This is a
fixture migration, never import of a physical NAND or an arbitrary user disk.
"""
import argparse,hashlib,json,sqlite3,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'host'))
from phoedisk import VirtualDisk
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ['source','output','report']:ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();source=a.source.resolve(strict=True)
    if a.output.exists() or a.output.is_symlink():raise SystemExit('output must be new')
    with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True) as old:
        old.execute('BEGIN');meta=dict(old.execute('SELECT key,value FROM meta'))
        assert meta['kind']=='phoe-logical-model-only-v1' and meta['physical_seed']=='none'
        sectors=int(meta['sectors']);assert 0<sectors<=32768
        db=VirtualDisk(a.output,create=True,sectors=sectors)
        h=hashlib.sha256();count=0
        try:
            for lba,data in old.execute('SELECT lba,data FROM sectors ORDER BY lba'):
                assert type(lba) is int and 0<=lba<sectors and len(data)==2048
                h.update(struct.pack('<I',lba)+data);db.write(lba,data);count+=1
            db.sync();state=db.state()
            check=hashlib.sha256()
            for lba,data in old.execute('SELECT lba,data FROM sectors ORDER BY lba'):
                actual=db.read(lba,1);assert actual==data
                check.update(struct.pack('<I',lba)+actual)
            assert h.digest()==check.digest()
        finally:db.close()
    report=dict(schema='si2-independent-fixture-migration/1',source=str(source),
        source_meta=meta,source_snapshot_semantic_sha256=h.hexdigest(),
        sectors_copied=count,destination=state,whole_disk_loaded_into_RAM=False,
        original_source_open_mode='SQLite mode=ro with consistent read transaction',
        real_NAND_input=False,passed=True)
    a.report.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()

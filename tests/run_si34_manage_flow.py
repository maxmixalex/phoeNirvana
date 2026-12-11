#!/usr/bin/env python3
"""Repeatable CLI evidence with a small newly created legal host fixture."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,subprocess,sys
W=Path(__file__).resolve().parents[1];ap=argparse.ArgumentParser(description='Create and exercise a new small actual-C management fixture; never uses a device.');ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();O=args.output.absolute();O.mkdir();source=O/'source';source.mkdir();(source/'user-files').mkdir();(source/'user-files/notes.tns').write_bytes(b'User fixture: keep this file.\n');(source/'Launcher.tns').write_bytes(b'Program fixture, no executable payload.\n');(source/'resource.pnrs.tns').write_bytes(b'External sidecar fixture, not an imported filesystem.\n')
spec=importlib.util.spec_from_file_location('manage',W/'tools/si34_manage.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
uuid='7133030405060708090a0b0c0d0e0f10';container=source/'disk.pnsc';payload=O/'fixture-payload.bin';payload.write_bytes((b'actual-C-journal-fixture\n'*100)[:2048])
records=[]
def call(argv,name,expected=0):
 p=subprocess.run(list(map(str,argv)),capture_output=True,text=True,timeout=60);(O/(name+'.stdout.json')).write_text(p.stdout);(O/(name+'.stderr.txt')).write_text(p.stderr);assert p.returncode==expected,(name,p.returncode,p.stderr)
 records.append(dict(name=name,argv=list(map(str,argv)),exit_code=p.returncode,stdout=m.source_pin(O/(name+'.stdout.json')),stderr=m.source_pin(O/(name+'.stderr.txt'))));return json.loads(p.stdout)if p.stdout else None
with m.native_tool()as(exe,proof):
 call([exe,'create',container,8,uuid],'native-create');call([exe,'write',container,2,3,payload],'native-write')
# Legal strict journal, intentionally stale logical sector: represents pending
# replay bytes, not a claim of actual device crash or measured power loss.
with container.open('r+b')as f:f.seek(m.OVERHEAD+3*2048);f.write(b'Z'*2048);f.flush();os.fsync(f.fileno())
container.chmod(0o400);before=m.inventory(source);argv=[sys.executable,W/'tools/si34_manage.py']
inspected=call(argv+['inspect',container,'--expected-uuid',uuid],'inspect')
assert inspected['verification']['replay_changes_captured_bytes']
backup=call(argv+['backup',container,O/'backup','--expected-uuid',uuid],'backup')
checked=call(argv+['check-backup',O/'backup','--expected-uuid',uuid],'check-backup')
restored=call(argv+['restore',O/'backup',O/'restored','--expected-uuid',uuid],'restore')
call(argv+['plan-uninstall',source,'disk.pnsc',O/'backup',O/'UNINSTALL.json','--expected-uuid',uuid,'--program','Launcher.tns','--preserve','user-files'],'plan-uninstall')
restore_before=m.source_pin(O/'restored/container.pnsc');call(argv+['restore',O/'backup',O/'restored','--expected-uuid',uuid],'refuse-existing',1);assert m.source_pin(O/'restored/container.pnsc')==restore_before
call(argv+['backup',container,O/'wrong-identity','--expected-uuid','8233030405060708090a0b0c0d0e0f10'],'refuse-identity',1)
assert not (O/'wrong-identity').exists();after=m.inventory(source);assert before==after
assert (O/'backup/container.pnsc').read_bytes()==container.read_bytes()
r=(O/'restored/container.pnsc').read_bytes();assert r[m.OVERHEAD+3*2048:m.OVERHEAD+4*2048]==payload.read_bytes()
plan=json.loads((O/'UNINSTALL.json').read_text());assert not plan['actions_executed'] and len(plan['removal_candidates'])==1 and {x['name']for x in plan['retained_files']}=={'disk.pnsc','resource.pnrs.tns','user-files/notes.tns'}
summary=dict(schema='si34-existing-container-actual-file-flow/1',fixture_description='8-sector actual strict-C container; valid latest committed journal with host-constructed stale logical replay bytes',fixture_native_build=proof,calls=records,source_inventory_before=before,source_inventory_after=after,original_container_0400=True,original_bytes_and_inventory_unchanged=True,backup_byte_exact=True,restored_replayed_sector_matches_payload=True,uninstall_actions_executed=[],sidecar_not_imported=True,guest_executed=False,device_executed=False,system_qualification_added=False,source_files={p:m.source_pin(W/p)for p in ('tools/si34_manage.py','tests/test_si34_manage.py','tools/pnst_file.c','src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h','tests/run_si34_manage_flow.py')},outputs={str(p.relative_to(O)):m.source_pin(p)for p in (O/'backup/container.pnsc',O/'backup/MANIFEST.json',O/'restored/container.pnsc',O/'restored/MANIFEST.json',O/'UNINSTALL.json')})
(O/'RESULT.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(m.source_pin(O/'RESULT.json')))

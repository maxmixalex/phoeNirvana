"""Mutate only private host code copies; original artifact/media bytes stay intact."""
import copy,json,os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from prepare_si34_inner_inventory import pin,ROOT
from si34_inner_admission import artifact_contract,compile_command

@unittest.skipUnless(os.environ.get('SI34_CAPTURE_REQUEST'),'actual prepared artifact fixture required')
class ArtifactControls(unittest.TestCase):
 def test_self_consistent_profile_and_ELF_pins_do_not_override_source(self):
  original=json.loads(Path(os.environ['SI34_CAPTURE_REQUEST']).read_text())
  for target,offset,message in [('probe-image.bin',0x100,'profile must equal'),
                                ('container-export.elf',4096,'independently rebuilt')]:
   with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='inner-artifact-negative-',dir=ROOT.parent/'recovery')as temp:
    out=Path(temp);r=copy.deepcopy(original);r['execution_directory']=str(out/'execution')
    r['artifacts']=[]
    for item in original['artifacts']:
     p=out/Path(item['path']).name;shutil.copyfile(item['path'],p);r['artifacts'].append(pin(p))
    r['build_command']=compile_command(r['inputs'],out/'container-export.elf')
    p=out/target;data=bytearray(p.read_bytes());data[offset]^=1;p.write_bytes(data)
    for item in r['artifacts']:
     if item['path']==str(p):item.update(pin(p))
    with self.assertRaisesRegex(ValueError,message):artifact_contract(r)

if __name__=='__main__':unittest.main()

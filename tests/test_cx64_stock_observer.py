"""Actual stopped CX memory positive/negative checks; never runs a guest."""
import json, os, struct, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import cx64_cold_evidence as e
from cx64_public_abi import RESOURCE_REL
from cx64_stock_observer import observe_vfs, observe_r914

class ChangedMemory:
    def __init__(self,m,changes):self.m,self.changes,self.control,self.ttbr=m,changes,m.control,m.ttbr
    def virtual(self,a,n):
        b=bytearray(self.m.virtual(a,n))
        for p,value in self.changes.items():
            if a<=p<a+n:b[p-a]=value
        return bytes(b)


def check_actual(root):
    d=root/'cx64-cold-executor-request-r2/execution';r=json.loads((d/'RESULT.json').read_text());q=json.loads((d.parent/'REQUEST.json').read_text())
    m,_=e.snapshot(d/'final.snp',d/'media.owned.raw',q['roles']['boot1']['path'],r['summary'],r['delta'])
    raw=Path(q['roles']['original_raw']['path']).read_bytes();resources=(root/'cx64-source'/RESOURCE_REL).read_bytes()
    fields=observe_vfs(m,raw);dispatch=observe_r914(m,raw,resources)
    cases=[]
    def reject(name,fn):
        try:fn()
        except (ValueError,struct.error) as x:cases.append(dict(name=name,rejected=True,reason=str(x)))
        else:raise AssertionError('not rejected: '+name)
    for name,address in [('CX code',0x10381634),('CX literal',0x103830a0),
        ('REL operations',0x10b6cd64+0x14),('mount ops link',0x10b6d2b4),
        ('REL table capacity',fields['REL_handles']['address']+9)]:
        reject(name,lambda address=address:observe_vfs(ChangedMemory(m,{address:0xff}),raw))
    drive=fields['REL_drives'][0]['address'];changes={drive+4+i:b for i,b in enumerate(struct.pack('<I',drive))}
    reject('REL list cycle',lambda:observe_vfs(ChangedMemory(m,changes),raw))
    for name,address in [('SVC vector',8),('r914 dispatcher',dispatch['actual_dispatcher']),
        ('r914 table',dispatch['actual_table']),('public service',0x103778e0)]:
        old=m.virtual(address,1)[0]
        reject(name,lambda address=address,old=old:observe_r914(ChangedMemory(m,{address:old^1}),raw,resources))
    reject('wrong CX raw',lambda:observe_vfs(m,b'X'+raw[1:]))
    reject('wrong r914 resources',lambda:observe_r914(m,raw,b'X'+resources[1:]))
    return cases

class ActualColdObserverTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv('CX64_FIXTURE_ROOT'), 'private exact CX fixture required')
    def test_actual_cold_and_twelve_mutations(self):
        cases=check_actual(Path(os.environ['CX64_FIXTURE_ROOT']))
        self.assertEqual(len(cases),12)
        self.assertTrue(all(c['rejected'] for c in cases))

if __name__=='__main__': unittest.main()

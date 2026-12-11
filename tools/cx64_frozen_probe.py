"""Load only the exact preserved 32c68d7 helper bytes, at their original paths.

The frozen executor is never patched or passed another RESULT schema. Only its
pure readers and low-level copy/process primitives are shared by new tools.
"""
import hashlib,sys
from pathlib import Path

FROZEN_SPECS=[{'path': '/path/to/private-workspace/phoe-cx-adapt/tools/cx64_probe_contract.py', 'bytes': 11470, 'sha256': '9c980f971ca8bc1f956bbd2e59a82f4bd5b8e271dde1ffaa379faa69ed8d4d2f'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/cx64_stock_observer.py', 'bytes': 8400, 'sha256': 'cd7727cd2764ca3784a21ddac6a0c2e92fb5b5e480de3b00638a15ddc302e511'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/execute_cx64_probe.py', 'bytes': 15305, 'sha256': '7ea27ba628178844ba20c9c74d5af525610f3870dfb9b10ff83fabc1fc352ea6'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/cx64_probe_evidence.py', 'bytes': 10650, 'sha256': 'ed87c6ed460738ada8081ead76f52fc1d8c54398ae3f25954b89e7e5e77a0616'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/execute_cx64_cold.py', 'bytes': 15457, 'sha256': 'f541139c3856b6fba9e5aed0637091c42196cdb689519daa020f10406bc244de'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/cx64_cold_evidence.py', 'bytes': 15504, 'sha256': 'dbffcea05a3336a7bf6d0597d1e82926b9374043cec45be2fed06f741f799136'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/cx64_public_abi.py', 'bytes': 9436, 'sha256': '0a33d992647a6bba8f059ccf6a14be5c556c92b1d12a366c7f3024e5917297fd'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/prepare_cx64_cold.py', 'bytes': 5992, 'sha256': '722837d231f5805c874d5cf1ad3b2910fd692004706d26663599384fde1f03a2'}, {'path': '/path/to/private-workspace/phoe-cx-adapt/tools/verify_cx64_original_baseline.py', 'bytes': 9893, 'sha256': '54fc244b905b61feeceefd7a8ad6decf2743a89650df1c2b984528596a2131bd'}]

def verify_frozen():
    for spec in FROZEN_SPECS:
        p=Path(spec['path'])
        if str(p.resolve(strict=True))!=spec['path'] or p.stat().st_size!=spec['bytes'] or hashlib.sha256(p.read_bytes()).hexdigest()!=spec['sha256']:
            raise ValueError('frozen helper bytes/path changed: '+str(p))
        name=p.stem
        if name in sys.modules and Path(sys.modules[name].__file__).resolve()!=p:
            raise ValueError('wrong already-imported helper path: '+name)
    return FROZEN_SPECS

verify_frozen()
sys.path.insert(0,str(Path(FROZEN_SPECS[0]['path']).parent))
import cx64_probe_contract as c
import cx64_probe_evidence as old_evidence
import execute_cx64_probe as old_runner
import cx64_cold_evidence as media
import execute_cx64_cold as cold
verify_frozen()

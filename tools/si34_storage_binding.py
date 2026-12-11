#!/usr/bin/env python3
"""Create a fully checked binding for the one explicit Standard8192 fixture."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'host'))
from phoeplatform.storage import STANDARD8192,pin,verify_binding
from si34_install import publish_bytes,canonical


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('container','resource-profile','logical-volume','logical-proof','output'):
        p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args()
    record=dict(schema='si34-offline-storage-binding/1',storage=STANDARD8192,
        inputs={k:pin(getattr(a,k)) for k in ('container','resource_profile','logical_volume','logical_proof')},
        model_execution_authorized=False,physical_launch_allowed=False)
    # A failed validation never publishes a binding at the requested name.
    import tempfile
    with tempfile.TemporaryDirectory(prefix='si34-bind-') as directory:
        candidate=Path(directory)/'binding.json';candidate.write_bytes(canonical(record))
        verify_binding(candidate)
        publish_bytes(a.output.absolute(),canonical(record))
    print(json.dumps(verify_binding(a.output),indent=2))


if __name__=='__main__':main()

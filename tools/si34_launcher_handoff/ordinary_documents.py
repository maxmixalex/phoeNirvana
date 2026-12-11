"""Bound ordinary native document exports without inventing their expected bytes."""
from pathlib import Path, PurePosixPath
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check, file_pin, pinned


def prepare_exports(rows, output, inputs):
    check(type(rows)is list and len(rows)<=4,'at most four document exports')
    outputs=set();remotes=set();exports=[]
    for index,row in enumerate(rows):
        check(type(row)is dict and set(row)in ({'remote','file','max_bytes'},
            {'remote','file','max_bytes','expected'}),'document export fields')
        remote=row['remote'];name=row['file'];maximum=row['max_bytes']
        check(type(remote)is str and remote.startswith('/') and len(remote)<=128 and
            '\\'not in remote and '\x00'not in remote and
            '..'not in PurePosixPath(remote).parts and remote.endswith('.tns') and
            str(PurePosixPath(remote))==remote and not remote.startswith('//'),
            'bounded absolute native document path')
        check(type(name)is str and name.startswith('download-') and name.endswith('.tns') and
            14<=len(name)<=96 and Path(name).name==name and '\\'not in name and '\x00'not in name,
            'new local document output basename')
        check(name not in outputs and remote not in remotes,'duplicate document export')
        outputs.add(name);remotes.add(remote)
        check(type(maximum)is int and 16<=maximum<=4*1024*1024,'document byte bound')
        check(not (output/name).exists(),'document output already exists')
        expected_key=None
        if 'expected'in row:
            expected_key='document_expected_'+str(index)
            pinned(row['expected'],maximum);inputs[expected_key]=row['expected']
        exports.append(dict(remote=remote,file=name,max_bytes=maximum,expected_input=expected_key))
    return exports


def observe_exports(specs,output,actions,inputs):
    results=[]
    for row in specs:
        path=output/row['file'];actual=file_pin(path)if path.is_file()else None
        matching=[a for a in actions if a['kind']=='get-file'and a['remote']==row['remote']]
        completed=len(matching)==1 and matching[0]['finished'] is True and matching[0]['progress']==100
        bounded=bool(actual and 16<=actual['bytes']<=row['max_bytes'])
        prefix=path.read_bytes()[:16].hex()if bounded else None
        key=row['expected_input'];expected=inputs[key]if key else None
        exact=None if expected is None else bool(actual and
            all(actual[k]==expected[k]for k in ('bytes','sha256')))
        results.append(dict(remote=row['remote'],actual=actual,expected=expected,
            expected_identity_previously_known=expected is not None,exact=exact,
            native_USB_action=matching[0]if len(matching)==1 else None,
            native_USB_completed=completed,bounded=bounded,prefix_hex=prefix,
            accepted=completed and bounded and exact is not False,
            archive_content_or_application_result_inferred=False))
    return results

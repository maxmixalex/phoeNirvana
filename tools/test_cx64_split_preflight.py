#!/usr/bin/env python3
"""Exercise pending-PUT admission against an actual accepted CX endpoint.

All cases are prepare-only and replace Popen with a refusal. No machine runs.
"""
import argparse
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import run_cx64_runtime as runtime
from verify_cx64_original_baseline import pin,require

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','model-build','promoter-build','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();parent=json.loads(a.parent.read_text());inputs=parent['inputs'];put=parent['asset_transfer']
    require(parent['accepted'] and put['operation']=='put','actual accepted pending PUT required')
    base=dict(seconds=90,keys=[],touches=[],frames_us=[],purpose='Component-only exact GET admission from the actually completed pending PUT.',
        parent_frame_sha256=pin(a.parent.parent/'final.ppm')['sha256'],asset=dict(remote=put['remote'],file=put['file'],operation='get'))
    cases=[]
    real_popen=runtime.subprocess.Popen
    model_path=json.loads(a.model_build.read_text())['binary']['path']
    def forbid_model(command,*args,**kwargs):
        if Path(command[0]).resolve()==Path(model_path).resolve():raise AssertionError('a component test tried to execute a model')
        return real_popen(command,*args,**kwargs)
    runtime.subprocess.Popen=forbid_model
    with TemporaryDirectory(prefix='cx64-preflight-')as tmp:
        root=Path(tmp)
        def run(label,actions,error=None,model=None):
            path=root/(label+'.json');path.write_text(json.dumps(actions))
            args=SimpleNamespace(launcher=Path(inputs['launcher']['path']),model_build=model or a.model_build,parent=a.parent,
                actions=path,boot1=Path(inputs['boot1']['path']),fixed_time=Path(inputs['fixed_time']['path']),raw=Path(inputs['raw']['path']),
                output=root/label,prepare_only=True,promoter_build=a.promoter_build)
            try:result=runtime.execute(args)
            except ValueError as ex:
                require(error is not None and error in str(ex),'unexpected preflight refusal: '+str(ex))
                cases.append(dict(case=label,refused=True,reason=str(ex),model_executed=False));return
            require(error is None and result['prepared'] and not result['accepted'],'unexpected preflight admission')
            cases.append(dict(case=label,prepared=True,model_executed=False))
        action=copy.deepcopy(base);del action['asset'];action['keys']=[[500000,0,1,1],[600000,0,1,0]]
        run('pending_UI_rejected',action,'pending PUT permits only')
        action=copy.deepcopy(base);action['asset']['file']['sha256']='0'*64
        run('wrong_asset_rejected',action,'GET must verify immediate')
        action=copy.deepcopy(base);action['asset']['remote']='/payload.pncz.tns'
        run('wrong_path_rejected',action,'GET must verify immediate')
        other=root/'other-model.json';model=json.loads(a.model_build.read_text());model['component_test_extra']='different manifest';other.write_text(json.dumps(model))
        run('changed_model_closure_rejected',base,'GET model/source closure differs',other)
        run('exact_GET_prepared',base)
        first=root/'a';second=root/'b';data=bytes(range(256))*513
        first.write_bytes(data);second.write_bytes(data);require(runtime.exact_file_equal(first,second),'equal files differ')
        altered=bytearray(data);altered[65536]^=1;second.write_bytes(altered)
        require(not runtime.exact_file_equal(first,second),'chunk boundary change missed')
        second.write_bytes(data[:-1]);require(not runtime.exact_file_equal(first,second),'length difference missed')
        cases.append(dict(case='streaming_byte_equality',equal_pass=True,chunk_boundary_corruption_rejected=True,length_rejected=True))
    result=dict(schema='cx64-split-transfer-host-admission/1',passed=True,parent=pin(a.parent),model=pin(a.model_build),runner=pin(runtime.__file__),tester=pin(__file__),cases=cases,model_executed=False,physical_execution=False)
    a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(pin(a.output)))
if __name__=='__main__':main()

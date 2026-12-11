#!/usr/bin/env python3
"""Explicit entry for the pinned diagnostic build, never an execution admission.

Default: revalidate the request only. --build-diagnostic-candidate replaces
this process with the exact existing build pipeline after revalidation. The
pipeline's original failure reporting/exit behavior remains unchanged.
"""
import argparse
import json
import os
from pathlib import Path
import sys

from plan_si34_diagnostic_after_log import ROOT, safe_host, validate_request
from si34_diagnostic_after_log import check, pin


def build(request_path):
    safe_host()
    before = pin(request_path)
    request = validate_request(request_path)
    output = Path(request['candidate_output'])
    check(not output.exists() and not output.is_symlink(), 'diagnostic output must be unused')
    check(request['diagnostic_only'] is True and request['ordinary_execution_admission'] is False and
          request['old_installed_revision_schema_reused'] is False, 'diagnostic build scope differs')
    argv = request['build_argv']
    check(argv[:2] == [sys.executable,str(ROOT/'tools/build_si34_candidate.py')] and
          pin(request_path) == before, 'fixed builder/request identity differs')
    # No shell, planner, model, native function call or installation entry.
    # An interrupted build remains an incomplete separate CANDIDATE directory.
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_','SI2_'))}
    env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1')
    os.chdir(ROOT)
    os.execvpe(argv[0],argv,env)
    raise RuntimeError('exec unexpectedly returned')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',type=Path,required=True)
    parser.add_argument('--build-diagnostic-candidate',action='store_true')
    args = parser.parse_args()
    if args.build_diagnostic_candidate: build(args.request)
    else:
        validate_request(args.request)
        print(json.dumps(dict(request=pin(args.request),build_executed=False,guest_executed=False)))


if __name__=='__main__':main()

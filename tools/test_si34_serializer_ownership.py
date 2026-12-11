#!/usr/bin/env python3
"""Actual ARM writer/cleanup telemetry with explicit native service fixtures.

This exercises the patched original writer, checked archive allocation and
close, and original archive destructor. Allocator, compression and native FILE
APIs are host substitutes; no ordinary UI or real-media claim is made.
"""
import argparse
import json
from pathlib import Path
from build_si34_save_publish import load_module, apply_save_module, verify_save_module, BASE, START
from si34_cm24_return import END as MENU_END, pin, check
from test_si34_save_guard import exercise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','previous-module','runtime','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    module,_,symbols=load_module(a.module)
    previous,_,_=load_module(a.previous_module)
    runtime=json.loads(a.runtime.read_text())
    image_pin=runtime['model_image']
    check(pin(image_pin['path'])==image_pin,'runtime input changed')
    image=bytearray(Path(image_pin['path']).read_bytes())
    row=next(x for x in runtime['native_modules'] if x['id']=='native-save-publication-cm24-v1')
    # Later integration candidates have pinned native modules between the
    # shared menu and save reservation. Their bytes are not an unused gap.
    used_end=max([MENU_END]+[x['physical_start']+x['bytes'] for x in runtime['native_modules']
        if x['id']!=row['id'] and x['physical_start']+x['bytes']<=START])
    verify_save_module(row,image,used_end,BASE+len(image),previous['return_module']['path'])
    for patch in previous['patches']:
        pos=patch['address']-BASE
        image[pos:pos+len(bytes.fromhex(patch['before']))]=bytes.fromhex(patch['before'])
    image[START-BASE:START-BASE+previous['module_bytes']]=bytes([0xa7])*previous['module_bytes']
    original=Path(module['original']['path']).read_bytes()
    apply_save_module(image,original,a.module,used_end,BASE+len(image),module['return_module']['path'])
    names=('new-file','archive-allocation','archive-file-open','xml-object','xml-buffer','xml-write',
        'page-object','buffers-init','deflate-init','crypto-init','member-init','content-final',
        'callback-error','short-write','flush-error','close-error')
    cases=[exercise(bytes(image),symbols,name,publication=True) for name in names]
    result=dict(schema='si34-CM24-serializer-ownership-ARM-fixtures/1',passed=True,cases=cases,
        module=pin(a.module),previous_module=pin(a.previous_module),runtime=pin(a.runtime),
        original=module['original'],actual_original_writer_and_archive_destructor_executed=True,
        native_allocator_compression_and_FILES_are_explicit_host_stubs=True,
        source_runtime_unmodified=pin(image_pin['path'])==image_pin,
        full_model_or_UI_pass=False,native_media_persistence_proved=False,
        test=pin(__file__),fixture=pin(Path(__file__).with_name('test_si34_save_guard.py')))
    with a.output.open('x') as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(cases),report=pin(a.output))))


if __name__=='__main__':main()

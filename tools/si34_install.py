#!/usr/bin/env python3
"""Plan and resume fresh offline container packages; never deploy to a device."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'host'))
from phoeplatform import require_offline_build
from phoedisk import DiskError, VirtualDisk
import si34_manage as management

SECTOR, OVERHEAD, OUTER_SECTORS, RUNTIME_SECTORS = 2048, 22528, 59008, 15555
FIXED_CAPACITIES_MIB = (16, 32, 48, 64)
HOST_WORK_MARGIN = 8 << 20
MAX_SECTORS = (0x7fffffff-OVERHEAD)//SECTOR
SOURCES = ['tools/si34_install.py', 'tools/si34_manage.py', 'tools/pnst_file.c',
    'src/stock_container/pnsc_transaction.c', 'src/stock_container/pnsc_transaction.h',
    'host/phoeplatform/__init__.py', 'host/phoeplatform/storage.py', 'host/phoeplatform/catalog.json']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()


def regular_path(path):
    path = Path(path).absolute()
    for item in (path, *path.parents):
        require(not item.is_symlink(), 'symlink input or ancestor: '+str(item))
    require(path.is_file(), 'regular file required: '+str(path))
    return path


def pin(path):
    path = regular_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), 'non-regular input')
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
        after = os.fstat(stream.fileno())
    require((before.st_size, before.st_mtime_ns, before.st_ino) ==
            (after.st_size, after.st_mtime_ns, after.st_ino), 'input changed while hashing')
    return dict(path=str(path), bytes=after.st_size, sha256=h.hexdigest())


def checked(spec):
    require(pin(spec['path']) == spec, 'pinned source changed: '+spec['path'])
    return Path(spec['path'])


def relative(name):
    value = PurePosixPath(name)
    require(name and not value.is_absolute() and str(value) == name and
            '..' not in value.parts and '\\' not in name, 'unsafe staged path')
    return name


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_bytes(path, data):
    """Publish a new complete file atomically, never replacing an existing name."""
    require(not path.is_symlink(), 'publication target is a symlink')
    fd, temporary = tempfile.mkstemp(prefix='.publish-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        sync_directory(path.parent)
    finally:
        os.unlink(temporary)


def capacity(sectors, *, reserve_bytes=4 << 20, outer_free_bytes=None,
             resource_bytes=0, preserved_user_bytes=0):
    for name, value in [('sectors', sectors), ('reserve', reserve_bytes),
                        ('resource bytes', resource_bytes), ('user bytes', preserved_user_bytes)]:
        require(type(value) is int and value >= 0, name+' must be a nonnegative integer')
    require(1 <= sectors <= MAX_SECTORS, 'container sector limit')
    outer = OUTER_SECTORS*SECTOR
    file_bytes = OVERHEAD+sectors*SECTOR
    require(file_bytes+reserve_bytes <= outer, 'fresh container plus reserve exceeds fixed outer volume')
    require(resource_bytes <= sectors*SECTOR, 'planned resource payload exceeds logical capacity')
    if outer_free_bytes is not None:
        require(type(outer_free_bytes) is int and 0 <= outer_free_bytes <= outer,
                'declared outer free-space bound')
        require(file_bytes+reserve_bytes <= outer_free_bytes,
                'fresh container plus reserve exceeds declared outer free space')
    mib = sectors*SECTOR//(1 << 20)
    return dict(sectors=sectors, sector_bytes=SECTOR, logical_capacity_bytes=sectors*SECTOR,
        fixed_capacity_mib=mib if sectors*SECTOR == mib*(1 << 20) and mib in FIXED_CAPACITIES_MIB else None,
        container_file_bytes=file_bytes, transaction_overhead_bytes=OVERHEAD,
        fixed_outer_logical_sectors=OUTER_SECTORS, fixed_outer_logical_bytes=outer,
        requested_outer_reserve_bytes=reserve_bytes, declared_outer_free_bytes=outer_free_bytes,
        outer_free_space_measured_by_this_tool=False, actual_inner_filesystem_free_bytes=None,
        planned_resource_payload_bytes=resource_bytes,
        logical_space_after_resource_bytes_before_FS_metadata=sectors*SECTOR-resource_bytes,
        preserved_user_backup_bytes=preserved_user_bytes,
        user_backups_are_not_imported_into_inner_filesystem=True,
        host_staging_payload_bytes=file_bytes+resource_bytes+preserved_user_bytes,
        current_runtime_geometry_matches=sectors == RUNTIME_SECTORS,
        inner_filesystem_resize_implemented=False, outer_NAND_capacity_changed=False,
        physical_NAND_bytes_recovered=0)


def selected_sectors(sectors=None, capacity_mib=None):
    require(sectors is None or capacity_mib is None, 'choose sectors or a fixed MiB capacity')
    if sectors is not None:
        require(type(sectors) is int, 'sector count must be an integer')
        return sectors
    size = 16 if capacity_mib is None else capacity_mib
    require(type(size) is int and size in FIXED_CAPACITIES_MIB,
            'fixed capacity must be 16, 32, 48 or 64 MiB')
    return size*(1 << 20)//SECTOR


def workspace_budget(budget, files, logical_sqlite):
    sidecars = sum(row['source']['bytes'] for row in files)
    # The formatter really preallocates/writes the full file. Readiness keeps
    # one separate recovery copy; SQLite export and recovery are sequential.
    temporary = max(budget['container_file_bytes'],
                    budget['logical_capacity_bytes'] if logical_sqlite else 0)
    final = budget['container_file_bytes'] + sidecars
    return dict(staged_payload_bytes=final, resource_and_user_sidecar_bytes=sidecars,
                temporary_payload_peak_bytes=temporary,
                compiler_manifest_filesystem_margin_bytes=HOST_WORK_MARGIN,
                required_free_bytes_for_new_stage=final+temporary+HOST_WORK_MARGIN,
                backups_counted_in_sidecars=True, sparse_allocation_assumed=False,
                all_temporary_work_on_stage_filesystem=True)


def check_host_space(path, required):
    available = shutil.disk_usage(path).free
    require(available >= required,
            f'host workspace needs {required} free bytes; {available} available')
    return dict(path=str(Path(path).absolute()), available_bytes=available,
                required_bytes=required, measured=True)


def user_inventory(directory):
    if directory is None:
        return []
    root = Path(directory).absolute()
    require(root.is_dir() and not root.is_symlink(), 'user directory required')
    rows = []
    for path in sorted(root.rglob('*')):
        require(not path.is_symlink(), 'user file/directory symlink refused')
        if path.is_file():
            rows.append(dict(destination='user-files/'+relative(path.relative_to(root).as_posix()),
                             source=pin(path), role='preserved-user-file'))
        else:
            require(path.is_dir(), 'unsupported user file type')
    return rows


def profile_inventory(manifest):
    if manifest is None:
        return None, []
    from lean.resource_profiles import verify, import_specs, regular_bytes
    manifest = regular_path(manifest)
    schema = json.loads(regular_bytes(manifest, 2 << 20)).get('schema')
    if schema == 'phoe-resource-profile/5-python-libraries-samples-off':
        from lean.python_samples_off_profiles import verify, import_specs
    record = verify(manifest)
    rows = [dict(destination='resources/'+Path(item['path']).name,
                 source=pin(item['path']), role='resource-payload', inner_target=item['target'])
            for item in import_specs(manifest)]
    for name in ('PROFILE.json', 'INVENTORY.json'):
        rows.append(dict(destination='resources/'+name, source=pin(manifest.parent/name),
                         role='resource-provenance'))
    result = dict(manifest=pin(manifest), source=pin(record['source_file']['path']),
                  name=record['profile'], contract_sha256=record['contract_sha256'])
    if schema == 'phoe-resource-profile/5-python-libraries-samples-off':
        result.update(schema=schema, base_profile=record['base_profile'])
    if record.get('copy_code_source'):
        result.update(copy_code_source=pin(record['copy_code_source']['path']),
                      sample_policy=record['sample_policy'], experimental=True)
    return result, rows


def sqlite_logical(path, sectors, export=None):
    """Read strict logical storage through its own bounded, read-only API."""
    original = pin(path)
    h = hashlib.sha256()
    with VirtualDisk(path, readonly=True, sectors=sectors, sector_bytes=SECTOR) as disk:
        state = disk.state()
        for lba in range(0, sectors, 4):
            block = disk.read(lba, min(4, sectors-lba))
            h.update(block)
            if export is not None:
                export.write(block)
        require(disk.state() == state, 'logical SQLite state changed while reading')
    require(pin(path) == original, 'logical SQLite input changed while reading')
    return dict(source=original, state=state, logical_sha256=h.hexdigest())


def source_paths(profile, logical_sqlite):
    paths = list(SOURCES)
    if profile:
        paths += ['tools/lean/'+name for name in ('resource_profiles.py', 'runtime_references.py',
                                                'sample_optional.py')]
        paths += ['legacy/CM24/source/boot/tools/resource_payload.py']
        if profile.get('schema') == 'phoe-resource-profile/5-python-libraries-samples-off':
            paths += ['tools/lean/'+name for name in ('python_samples_off_profiles.py',
                                                     'python_library_profiles.py', 'runtime_oracles.py')]
    if logical_sqlite:
        paths += ['host/phoedisk/__init__.py', 'host/phoedisk/store.py']
    return paths


def prepare(request, firmware, output, *, sectors=None, capacity_mib=None, uuid,
            profile=None, logical_image=None, logical_sqlite=None, user_files=None,
            reserve_bytes=4 << 20, outer_free_bytes=None, compiler=None):
    admission = require_offline_build(request, firmware)
    sectors = selected_sectors(sectors, capacity_mib)
    require(re.fullmatch('[0-9a-fA-F]{32}', uuid) and int(uuid, 16), 'nonzero 16-byte UUID required')
    output = Path(output).absolute()
    require(output.parent.is_dir() and not output.exists() and not output.is_symlink(),
            'stage must be a new directory below an existing parent')
    for parent in output.parents:
        require(not parent.is_symlink(), 'stage ancestor is a symlink')
    resource, files = profile_inventory(profile)
    files += user_inventory(user_files)
    require(len({r['destination']for r in files}) == len(files), 'duplicate staged output')
    resource_bytes = sum(r['source']['bytes']for r in files if r['role'] == 'resource-payload')
    user_bytes = sum(r['source']['bytes']for r in files if r['role'] == 'preserved-user-file')
    budget = capacity(sectors, reserve_bytes=reserve_bytes, outer_free_bytes=outer_free_bytes,
                      resource_bytes=resource_bytes, preserved_user_bytes=user_bytes)
    logical = pin(logical_image) if logical_image is not None else None
    require(not (logical_image and logical_sqlite), 'choose one logical input format')
    sqlite = sqlite_logical(logical_sqlite, sectors) if logical_sqlite is not None else None
    if logical:
        require(logical['bytes'] == budget['logical_capacity_bytes'], 'raw logical image must exactly match requested sectors')
    workspace = workspace_budget(budget, files, sqlite)
    space = check_host_space(output.parent, workspace['required_free_bytes_for_new_stage'])
    selected = compiler or shutil.which('cc') or shutil.which('gcc')
    require(selected, 'native C compiler required')
    selected = Path(selected).resolve(strict=True)
    plan = dict(schema='si34-offline-install-stage/1', destination=str(output), request=request,
        platform_admission=admission, firmware={k:pin(v)for k,v in firmware.items()},
        capacity=budget, host_workspace=workspace, host_space_at_prepare=space,
        uuid=uuid.lower(), logical_image=logical, logical_sqlite=sqlite,
        resource_profile=resource,
        user_source_directory=str(Path(user_files).absolute()) if user_files else None,
        files=files, compiler=pin(selected),
        source_files=[pin(ROOT/p)for p in source_paths(resource, sqlite)],
        physical_launch_allowed=False, device_installation_allowed=False,
        existing_files_replaced=False, existing_inner_filesystem_resized=False,
        inner_filesystem_format_or_resource_import_inferred=False)
    output.mkdir()
    publish_bytes(output/'PLAN.json', canonical(plan))
    return plan


def validate_plan(stage):
    plan_path = regular_path(stage/'PLAN.json')
    plan = json.loads(plan_path.read_text())
    require(plan['schema'] == 'si34-offline-install-stage/1' and plan['destination'] == str(stage), 'stage identity')
    require(re.fullmatch('[0-9a-f]{32}', plan['uuid']) and int(plan['uuid'], 16), 'invalid container UUID')
    require(plan['source_files'] == [pin(ROOT/p) for p in
            source_paths(plan['resource_profile'], plan['logical_sqlite'])], 'source pin set differs')
    for spec in plan['source_files']:
        checked(spec)
    checked(plan['compiler'])
    actual = require_offline_build(plan['request'], {k:checked(v)for k,v in plan['firmware'].items()})
    require(actual == plan['platform_admission'], 'platform admission changed')
    for row in plan['files']:
        relative(row['destination']);checked(row['source'])
    require(len({r['destination'] for r in plan['files']}) == len(plan['files']), 'duplicate output')
    if plan['resource_profile']:
        resource, rows = profile_inventory(checked(plan['resource_profile']['manifest']))
        require(resource == plan['resource_profile'] and
                rows == [r for r in plan['files']if r['role'] != 'preserved-user-file'], 'resource profile changed')
    else:
        require(all(r['role'] == 'preserved-user-file' for r in plan['files']), 'unbound resource files')
    require(user_inventory(plan['user_source_directory']) ==
            [r for r in plan['files']if r['role'] == 'preserved-user-file'], 'user files changed since staging plan')
    if plan['logical_image']:
        checked(plan['logical_image'])
        require(not plan['logical_sqlite'] and plan['logical_image']['bytes'] ==
                plan['capacity']['logical_capacity_bytes'], 'logical image capacity differs')
    if plan['logical_sqlite']:
        require(sqlite_logical(checked(plan['logical_sqlite']['source']), plan['capacity']['sectors']) ==
                plan['logical_sqlite'], 'logical SQLite input differs')
    b = plan['capacity']
    require(capacity(b['sectors'], reserve_bytes=b['requested_outer_reserve_bytes'],
        outer_free_bytes=b['declared_outer_free_bytes'],
        resource_bytes=sum(r['source']['bytes'] for r in plan['files'] if r['role'] == 'resource-payload'),
        preserved_user_bytes=sum(r['source']['bytes'] for r in plan['files'] if r['role'] == 'preserved-user-file')) == b,
        'capacity plan changed')
    require(plan['host_workspace'] == workspace_budget(b, plan['files'], plan['logical_sqlite']),
            'host workspace budget changed')
    require(plan['physical_launch_allowed'] is False and plan['device_installation_allowed'] is False,
            'stage cannot grant execution')
    return plan


def copy_exact(row, stage):
    source = checked(row['source'])
    target = stage/relative(row['destination'])
    target.parent.mkdir(parents=True, exist_ok=True)
    for parent in target.parents:
        require(not parent.is_symlink(), 'staged ancestor is a symlink')
    if target.exists() or target.is_symlink():
        actual = pin(target)
        require(all(actual[k] == row['source'][k]for k in ('bytes','sha256')), 'existing staged file differs')
        return actual
    fd, name = tempfile.mkstemp(prefix='.copy-', dir=target.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as out, source.open('rb') as src:
            shutil.copyfileobj(src, out, length=1 << 20)
            out.flush();os.fsync(out.fileno())
        require(all(pin(temporary)[k] == row['source'][k]for k in ('bytes','sha256')), 'copied bytes differ')
        checked(row['source'])
        os.link(temporary, target);sync_directory(target.parent)
    finally:
        temporary.unlink()
    return pin(target)


def logical_digest(container, bytes_expected):
    h = hashlib.sha256()
    with regular_path(container).open('rb') as stream:
        stream.seek(OVERHEAD)
        count = 0
        for block in iter(lambda: stream.read(1 << 20), b''):
            count += len(block);h.update(block)
    require(count == bytes_expected, 'logical data extent')
    return h.hexdigest()


def zero_digest(size):
    h = hashlib.sha256();block = bytes(1 << 20)
    while size:
        take = min(size, len(block));h.update(block[:take]);size -= take
    return h.hexdigest()


def expected_logical_digest(plan):
    if plan['logical_image']:
        return plan['logical_image']['sha256']
    if plan['logical_sqlite']:
        return plan['logical_sqlite']['logical_sha256']
    return zero_digest(plan['capacity']['logical_capacity_bytes'])


def ready_semantics(plan, plan_pin):
    """Fields derived from the immutable plan, never from READY's assertions."""
    imported = bool(plan['logical_image'] or plan['logical_sqlite'])
    return dict(schema='si34-offline-install-ready/1', plan=plan_pin,
        logical_data_sha256=expected_logical_digest(plan),
        source_user_files_unchanged=True, logical_import_byte_identical=imported,
        blank_container=not imported, inner_filesystem_formatted_by_this_tool=False,
        resources_copied_for_later_native_import=bool(plan['resource_profile']),
        resource_profile_matches_logical_filesystem_verified=False,
        existing_files_replaced=False, guest_executed=False,
        device_installation_allowed=False, physical_launch_allowed=False)


def native_command(plan, executable):
    return [str(checked(plan['compiler'])), '-std=c11', '-O2', '-Wall', '-Wextra',
        '-Werror', '-pedantic', '-I', str(ROOT/'src/stock_container'),
        str(ROOT/'src/stock_container/pnsc_transaction.c'), str(ROOT/'tools/pnst_file.c'),
        '-o', str(executable)]


@contextlib.contextmanager
def readiness_tool(plan, directory=None):
    # The original, pinned C engine performs the check. Never substitute a
    # Python format decoder or run recovery on the published stage itself.
    with tempfile.TemporaryDirectory(prefix='si34-ready-native-', dir=directory) as work:
        executable = Path(work)/'pnst-file'
        command = native_command(plan, executable)
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=30)
        for row in plan['source_files']:
            checked(row)
        checked(plan['compiler'])
        yield executable


def inspect_ready_container(plan, path):
    check_host_space(path.parent, plan['capacity']['container_file_bytes']+HOST_WORK_MARGIN)
    with management.Source(path) as source, readiness_tool(plan, path.parent) as executable, \
            tempfile.TemporaryDirectory(prefix='si34-ready-check-', dir=path.parent) as directory, \
            management.Directory(directory) as folder:
        original = source.pin()
        actual = management.inspect_copy(source.fd, folder.fd, executable, plan['uuid'])
        source.verify(original)
        require(actual['captured_container'] == {k:original[k] for k in ('bytes','sha256')},
                'readiness container capture differs')
        require(actual['replay_changes_captured_bytes'] is False,
                'published READY container still needs journal replay; original retained')
        native = actual['native_strict']
        require(native['format'] == 3 and native['uuid'] == plan['uuid'] and
                native['sectors'] == plan['capacity']['sectors'] and
                native['file_bytes'] == plan['capacity']['container_file_bytes'],
                'readiness container identity or geometry differs from plan')
        require(actual['logical_data'] == dict(
                bytes=plan['capacity']['logical_capacity_bytes'],
                sha256=expected_logical_digest(plan)), 'readiness logical bytes differ from plan')
        return original, native


def inspect_stage(stage):
    stage = Path(stage).absolute()
    plan_pin = pin(stage/'PLAN.json')
    plan = validate_plan(stage)
    require(pin(stage/'PLAN.json') == plan_pin, 'plan changed during readiness validation')
    ready = stage/'READY.json'
    if not ready.exists():
        return dict(state='staging', resumable=True, device_installation_allowed=False)
    with management.Source(ready) as receipt:
        ready_pin = receipt.pin()
        report = json.loads(os.pread(receipt.fd, ready_pin['bytes'], 0))
        semantics = ready_semantics(plan, plan_pin)
        require(set(report) == set(semantics) | {'files', 'native_container_recovery',
                'native_compiler_command', 'compiled_native_tool'}, 'readiness field set differs')
        for key, expected in semantics.items():
            require(type(report[key]) is type(expected) and report[key] == expected,
                    'readiness semantic field differs: '+key)
        files = []
        for row in plan['files']:
            target = stage/relative(row['destination'])
            expected = dict(path=str(target), **{k:row['source'][k] for k in ('bytes','sha256')})
            require(pin(target) == expected, 'staged payload differs from plan: '+row['destination'])
            files.append(expected)
        disk = pin(stage/'disk.pnst')
        require(disk['bytes'] == plan['capacity']['container_file_bytes'],
                'readiness container length differs from plan')
        files.append(disk)
        require(canonical(report['files']) == canonical(files), 'readiness file roles/pins differ from plan')
        # This is historical build metadata; its temporary executable need not
        # still exist. Current verification below builds and runs the pinned C.
        tool = report['compiled_native_tool']
        require(type(tool) is dict and set(tool) == {'path','bytes','sha256'} and
                type(tool['path']) is str and Path(tool['path']).is_absolute() and
                Path(tool['path']).name == 'pnst-file' and
                type(tool['bytes']) is int and tool['bytes'] > 0 and
                type(tool['sha256']) is str and re.fullmatch('[0-9a-f]{64}',tool['sha256']),
                'readiness historical tool identity differs')
        require(report['native_compiler_command'] == native_command(plan, tool['path']),
                'readiness compiler command differs from plan')
        captured, native = inspect_ready_container(plan, stage/'disk.pnst')
        require(captured == disk and canonical(report['native_container_recovery']) == canonical(native),
                'readiness actual native recovery differs')
        receipt.verify(ready_pin)
        for row in files:
            checked(row)
        require(validate_plan(stage) == plan and pin(stage/'PLAN.json') == plan_pin,
                'plan or inputs changed during readiness validation')
        receipt.verify(ready_pin)
        return dict(state='ready', resumable=False, ready=ready_pin,
                    plan_payloads_verified=True, native_rechecked_on_private_copy=True,
                    device_installation_allowed=False)


def resume(stage):
    stage = Path(stage).absolute()
    require(stage.is_dir() and not stage.is_symlink(), 'staging directory required')
    fd = os.open(stage/'.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = validate_plan(stage)
        if (stage/'READY.json').exists():
            return inspect_stage(stage)
        missing = sum(row['source']['bytes'] for row in plan['files']
                      if not (stage/row['destination']).exists())
        if not (stage/'disk.pnst').exists():
            missing += plan['capacity']['container_file_bytes']
        check_host_space(stage, missing+plan['host_workspace']['temporary_payload_peak_bytes']+HOST_WORK_MARGIN)
        files = [copy_exact(row, stage)for row in plan['files']]
        with tempfile.TemporaryDirectory(prefix='si34-container-build-', dir=stage) as directory:
            executable = Path(directory)/'pnst-file'
            command = [str(checked(plan['compiler'])), '-std=c11', '-O2', '-Wall', '-Wextra',
                '-Werror', '-pedantic', '-I', str(ROOT/'src/stock_container'),
                str(ROOT/'src/stock_container/pnsc_transaction.c'), str(ROOT/'tools/pnst_file.c'),
                '-o', str(executable)]
            subprocess.run(command, check=True, capture_output=True, text=True)
            tool = pin(executable)
            def call(*args):
                result = subprocess.run([str(executable), *map(str,args)], capture_output=True, text=True)
                require(result.returncode == 0, 'native container tool failed: '+result.stdout+result.stderr)
                return json.loads(result.stdout)
            c = call('capacity', plan['capacity']['sectors'])
            require(c['file_bytes'] == plan['capacity']['container_file_bytes'], 'native capacity differs')
            target = stage/'disk.pnst'
            if not target.exists() and not target.is_symlink():
                args = ['create', target, c['sectors'], plan['uuid']]
                if plan['logical_image']:
                    args.append(checked(plan['logical_image']))
                if plan['logical_sqlite']:
                    raw = Path(directory)/'logical.raw'
                    with raw.open('xb') as output:
                        state = sqlite_logical(checked(plan['logical_sqlite']['source']), c['sectors'], output)
                        require(state == plan['logical_sqlite'], 'logical SQLite export differs')
                        output.flush();os.fsync(output.fileno())
                    args.append(raw)
                call(*args)
            regular_path(target)
            recovery = call('recover', target, plan['uuid'])
            require(recovery['sectors'] == c['sectors'] and recovery['file_bytes'] == c['file_bytes'], 'staged native container identity differs')
            expected = expected_logical_digest(plan)
            require(logical_digest(target, c['logical_bytes']) == expected, 'staged logical bytes differ')
            files.append(pin(target))
        validate_plan(stage)
        report = dict(ready_semantics(plan, pin(stage/'PLAN.json')), files=files,
            native_container_recovery=recovery,
            native_compiler_command=command, compiled_native_tool=tool)
        publish_bytes(stage/'READY.json', canonical(report))
        return inspect_stage(stage)
    finally:
        os.close(fd)


def benchmark_plan(stages):
    rows = []
    for stage in stages:
        state = inspect_stage(stage)
        require(state['state'] == 'ready', 'benchmark input must be a completed offline stage')
        stage = Path(stage).absolute();p = validate_plan(stage)
        rows.append(dict(stage=str(stage), ready=state['ready'], platform=p['request']['platform'],
            tuple_id=p['platform_admission']['qualified_tuple_id'], profile=p['resource_profile'],
            capacity=p['capacity'], trial_input=pin(stage/'disk.pnst'),
            metrics=['native_mount_guest_ticks','resource_open_read_guest_ticks',
                     'durable_save_guest_ticks','inner_free_bytes_before_after',
                     'native_heap_largest_free_bytes','Python_GC_capacity_and_largest_free_bytes']))
    return dict(schema='si34-offline-benchmark-input-plan/1', inputs=rows,
        repetitions=3, each_trial_requires_new_writable_copy=True,
        results=[], benchmark_executed=False, host_wall_time_is_not_guest_time=True,
        runtime_geometry_must_be_revalidated=True, device_installation_allowed=False,
        model_execution_authorized=False, physical_launch_allowed=False)


def bind_storage(stage, logical_proof, output):
    from phoeplatform.storage import create_capacity_binding, verify_binding
    stage=Path(stage).absolute();plan=validate_plan(stage)
    require(plan['resource_profile'] is not None and plan['logical_sqlite'] is not None,
            'storage binding requires a formatted resource SQLite import, not a blank or padded container')
    require(inspect_stage(stage)['state']=='ready','storage binding requires a completed stage')
    record=create_capacity_binding(stage/'disk.pnst',checked(plan['resource_profile']['manifest']),
                                   checked(plan['logical_sqlite']['source']),logical_proof)
    require(record['storage']['uuid']==plan['uuid'] and
            record['storage']['sectors']==plan['capacity']['sectors'],'stage/storage identity differs')
    output=Path(output).absolute()
    require(output.parent.is_dir() and not any(p.is_symlink() for p in (output,*output.parents)),
            'new binding below an existing regular directory required')
    publish_bytes(output,canonical(record))
    return verify_binding(output)


def main():
    p = argparse.ArgumentParser(description=__doc__);sub = p.add_subparsers(dest='command',required=True)
    c = sub.add_parser('capacity')
    prepare_parser = sub.add_parser('prepare');prepare_parser.add_argument('--request',type=Path,required=True)
    prepare_parser.add_argument('--output',type=Path,required=True);prepare_parser.add_argument('--uuid',required=True)
    for name in ('stock31-raw','cm24-raw','cm24-captured-raw'):
        prepare_parser.add_argument('--'+name,type=Path,required=True)
    for name in ('profile','logical-image','logical-sqlite','user-files'):
        prepare_parser.add_argument('--'+name,type=Path)
    for parser in (c,prepare_parser):
        sizes = parser.add_mutually_exclusive_group()
        sizes.add_argument('--capacity-mib',type=int,choices=FIXED_CAPACITIES_MIB,
                           help='logical container capacity (default: 16 MiB)')
        sizes.add_argument('--sectors',type=int,help='explicit legacy/component geometry')
        parser.add_argument('--reserve-bytes',type=int,default=4 << 20)
        parser.add_argument('--outer-free-bytes',type=int)
    for name in ('resume','inspect'):
        parser = sub.add_parser(name);parser.add_argument('--stage',type=Path,required=True)
    b = sub.add_parser('benchmark-plan');b.add_argument('--stage',type=Path,action='append',required=True)
    b = sub.add_parser('bind-storage');b.add_argument('--stage',type=Path,required=True)
    b.add_argument('--logical-proof',type=Path,required=True);b.add_argument('--output',type=Path,required=True)
    a = p.parse_args()
    try:
        if a.command == 'prepare':
            result = prepare(json.loads(a.request.read_text()),
                {k:getattr(a,k)for k in ('stock31_raw','cm24_raw','cm24_captured_raw')}, a.output,
                sectors=a.sectors, capacity_mib=a.capacity_mib, uuid=a.uuid, profile=a.profile, logical_image=a.logical_image,
                logical_sqlite=a.logical_sqlite,
                user_files=a.user_files, reserve_bytes=a.reserve_bytes, outer_free_bytes=a.outer_free_bytes)
        elif a.command == 'capacity':
            result = capacity(selected_sectors(a.sectors,a.capacity_mib),reserve_bytes=a.reserve_bytes,outer_free_bytes=a.outer_free_bytes)
        elif a.command == 'resume': result = resume(a.stage)
        elif a.command == 'inspect': result = inspect_stage(a.stage)
        elif a.command == 'bind-storage':result=bind_storage(a.stage,a.logical_proof,a.output)
        else: result = benchmark_plan(a.stage)
        print(json.dumps(result,indent=2));return 0
    except (OSError,ValueError,KeyError,TypeError,DiskError,subprocess.SubprocessError)as error:
        print(json.dumps(dict(accepted=False,error=str(error),device_installation_allowed=False,
                             physical_launch_allowed=False)),file=sys.stderr);return 2


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Reversible host-only uninstall of explicitly reviewed ordinary files."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid as uuid_module
import si34_manage as m

ROOT = Path(__file__).resolve().parents[1]
REVIEW = 'si34-host-uninstall-review/2'
TRANSACTION = 'si34-host-uninstall-transaction/1'
MARKERS = ('APPLYING.json', 'COMMITTED.json', 'ROLLBACK.json', 'ROLLED-BACK.json')
SOURCES = ['tools/si34_uninstall.py', 'tools/si34_manage.py', *m.NATIVE_SOURCES]
LIMITS = dict(permanent_deletion_implemented=False, device_operation_performed=False,
             ARM_executed=False, model_executed=False, system_qualification=False)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def same(a, b):
    return m.canonical(a) == m.canonical(b)


def sources():
    return [m.source_pin(ROOT / p) for p in SOURCES]


def identity(st):
    return dict(device=st.st_dev, inode=st.st_ino, mode=st.st_mode, uid=st.st_uid, gid=st.st_gid)


def disjoint(a, b):
    a, b = m.absolute(a), m.absolute(b)
    return not a.is_relative_to(b) and not b.is_relative_to(a)


def names(values):
    need(type(values) is list and all(type(v) is str for v in values), 'name list required')
    result = sorted({m.relative(v) for v in values})
    need(result == values, 'name list must be sorted and unique')
    return result


def layout(root):
    inventory = m.inventory(root)
    for row in inventory['files']:
        st = os.stat(row['path'], follow_symlinks=False)
        need(dict(zip(('device','inode','mode','size','mtime_ns','ctime_ns'),m.signature(st))) ==
             row['host_identity'], 'file changed while recording ownership')
        row['host_identity'].update(uid=st.st_uid,gid=st.st_gid)
    directories = {}
    for name in inventory['directories']:
        with m.Directory(root / name) as d:
            directories[name] = identity(os.fstat(d.fd))
    with m.Directory(root) as d:
        need(os.fstat(d.fd).st_uid == os.geteuid(), 'owned root must belong to current user')
        chain = [list(v) for v in d.chain]
    return inventory, directories, chain


def selection(inventory, container, programs, data, preserve):
    rows = {r['name']: r for r in inventory['files']}
    need(len(rows) == len(inventory['files']), 'duplicate inventory file')
    for n in rows:
        m.relative(n)
    need(container in rows, 'container missing from inventory')
    programs, data, preserve = names(programs), names(data), names(preserve)
    need(not set(programs) & set(data), 'program/data roles overlap')
    need(set(programs + data) <= rows.keys(), 'selected file missing from inventory')
    need(all(p in rows or p in inventory['directories'] for p in preserve),
         'explicit preserve path missing')
    def protected(n):
        return any(p == '.' or n == p or n.startswith(p + '/') for p in preserve)
    need(all(not protected(n) for n in programs + data), 'explicit preserve conflicts with quarantine')
    need(all(n != container and not rows[n]['protected_container_magic'] for n in programs),
         'container cannot be declared a program')
    need(all(n == container or not rows[n]['protected_container_magic'] for n in data),
         'another container has no matching verified backup')
    return [dict(name=n, role='data' if n in data else 'program',
                 quarantine_name='%06d.payload' % i)
            for i, n in enumerate(sorted(programs + data))]


def review_contract(v):
    keys = {'schema', 'owned_root', 'container', 'uuid', 'programs', 'data_candidates',
            'user_preserve_paths', 'default_container_retained', 'inventory',
            'directories', 'root_chain', 'backup', 'backup_verification', 'source_files',
            'selected', 'actions_executed', *LIMITS}
    need(type(v) is dict and set(v) == keys and v['schema'] == REVIEW,
         'new explicit review/2 required; legacy review/1 cannot authorize quarantine')
    need(same({k:v[k] for k in LIMITS}, LIMITS) and v['actions_executed'] == [],
         'review cannot claim execution or permanent deletion')
    need(v['source_files'] == sources(), 'review source files changed')
    root = m.absolute(v['owned_root'])
    need(str(root) == v['owned_root'] and v['inventory']['root'] == str(root),
         'review root differs')
    need(m.relative(v['container']) == v['container'] and m.expected_uuid(v['uuid']) == v['uuid'],
         'container identity differs')
    selected = selection(v['inventory'], v['container'], v['programs'],
                         v['data_candidates'], v['user_preserve_paths'])
    need(same(v['selected'], selected), 'quarantine roles differ')
    need(type(v['default_container_retained']) is bool and
         v['default_container_retained'] == (v['container'] not in v['data_candidates']),
         'default container retention differs')
    backup = m.absolute(v['backup']['manifest']['path']).parent
    need(v['backup']['container']['path'] == str(backup/'container.pnsc'),
         'backup member roles differ')
    need(disjoint(root, backup), 'backup must be outside owned root')
    return root, backup


@contextlib.contextmanager
def backup_guard(v):
    root, backup = review_contract(v)
    with m.package(backup, v['uuid']) as (manifest, source, provenance, validate), \
            m.native_tool() as (executable, proof), \
            tempfile.TemporaryDirectory(prefix='si34-uninstall-check-') as temp, \
            m.Directory(temp) as folder:
        need(provenance == v['backup'], 'backup pins changed')
        actual = m.inspect_copy(source.fd, folder.fd, executable, v['uuid'])
        m.match_verification(actual, manifest)
        need(same(actual, v['backup_verification']), 'actual C backup verification differs')
        rows = {r['name']:r for r in v['inventory']['files']}
        need(manifest['container'] == {k:rows[v['container']][k] for k in ('bytes','sha256')},
             'backup does not capture the reviewed current container')
        validate()
        yield validate
        validate()


def initial_state(v):
    root, unused = review_contract(v)
    current, directories, chain = layout(root)
    need(same(current, v['inventory']) and same(directories, v['directories']) and
         chain == v['root_chain'], 'owned root inventory or directory identity changed')


def review(root, container, backup, output, uuid, *, programs=(), data=(), preserve=()):
    root, backup, output = map(m.absolute, (root, backup, output))
    need(disjoint(root, backup), 'backup must be outside owned root')
    need(disjoint(output, root) and disjoint(output, backup), 'review output overlaps inputs')
    inventory, directories, chain = layout(root)
    container, uuid = m.relative(container), m.expected_uuid(uuid)
    programs, data, preserve = [sorted(set(x)) for x in (programs, data, preserve)]
    selected = selection(inventory, container, programs, data, preserve)
    check = m.check_backup(backup, uuid)
    v = dict(schema=REVIEW, owned_root=str(root), container=container, uuid=uuid,
             programs=programs, data_candidates=data, user_preserve_paths=preserve,
             default_container_retained=container not in data, inventory=inventory,
             directories=directories, root_chain=chain, backup=check['package'],
             backup_verification=check['verification'], source_files=sources(),
             selected=selected, actions_executed=[], **LIMITS)
    with backup_guard(v) as validate_backup:
        def validate():
            initial_state(v); validate_backup()
        validate()
        return m.publish_plan(output, v, validate, lambda event:None)


def read_json(source):
    # Reject an oversized control file before Source.pin hashes its contents.
    need(source.initial[3] <= 16 << 20, 'control record too large')
    pin = source.pin()
    need(pin['bytes'] <= 16 << 20, 'control record too large')
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate control record key: '+key)
            result[key] = value
        return result
    def nonfinite(unused):
        raise ValueError('non-finite control record number')
    def finite_float(text):
        value = float(text)
        need(math.isfinite(value), 'non-finite control record number')
        return value
    # Prepared records are UTF-8. Bound structure before allocating a parsed
    # tree, independently of the host JSON implementation's recursion limit.
    text = os.pread(source.fd, pin['bytes'], 0).decode('utf-8')
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '{[':
            depth += 1
            need(depth <= 64, 'control record nesting exceeds 64 levels')
        elif char in '}]':
            depth -= 1
    try:
        value = json.loads(text,
                           object_pairs_hook=pairs, parse_constant=nonfinite,
                           parse_float=finite_float)
    except RecursionError as error:
        raise ValueError('control record nesting exceeds parser limit') from error
    source.verify(pin)
    return pin, value


def prepare(review_path, owned_root, transaction):
    owned_root, transaction = map(m.absolute, (owned_root, transaction))
    with m.Source(review_path) as review_source:
        review_pin, v = read_json(review_source)
        root, backup = review_contract(v)
        need(root == owned_root, 'explicit owned root differs')
        need(disjoint(transaction, root) and disjoint(transaction, backup) and
             disjoint(transaction, review_pin['path']), 'transaction overlaps inputs')
        with backup_guard(v) as validate_backup:
            initial_state(v)
            with m.Stage(transaction) as stage:
                need(os.fstat(stage.fd).st_dev == v['directories']['.']['device'],
                     'quarantine must share the owned root filesystem')
                for item in v['selected']:
                    parent = str(Path(item['name']).parent)
                    need(v['directories'][parent]['device'] == os.fstat(stage.fd).st_dev,
                         'selected file crosses filesystem')
                fd = os.open('.lock', os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
                             0o600, dir_fd=stage.fd)
                try:
                    os.fsync(fd); lock_identity = identity(os.fstat(fd))
                finally:
                    os.close(fd)
                stage.register('.lock', dict(bytes=0,sha256=hashlib.sha256(b'').hexdigest()))
                plan = dict(schema=TRANSACTION, transaction_id=uuid_module.uuid4().hex,
                            transaction=str(transaction), directory_identity=identity(os.fstat(stage.fd)),
                            parent_chain=[list(x) for x in stage.parent.chain],
                            lock_identity=lock_identity, review=review_pin, review_value=v,
                            source_files=sources(), **LIMITS)
                stage.write_json('TRANSACTION.json', plan)
                plan_digest = hashlib.sha256(m.canonical(plan)).hexdigest()
                for name in MARKERS:
                    stage.write_json(name+'.intent', marker_value(plan,plan_digest,name))
                def validate():
                    review_source.verify(review_pin); initial_state(v); validate_backup()
                validate(); stage.publish(lambda event:None, validate)
        pin = m.source_pin(transaction/'TRANSACTION.json')
        return dict(transaction=str(transaction), transaction_manifest=pin,
                    expected_plan_sha256=pin['sha256'], state='prepared',
                    data_policy='explicit reversible quarantine' if v['data_candidates'] else 'keep',
                    actions_executed=[], **LIMITS)


def marker_value(plan, digest, name):
    return dict(schema='si34-host-uninstall-marker/1', transaction_id=plan['transaction_id'],
                transaction_sha256=digest, marker=name)


def marker(directory, plan, digest, name):
    expected = marker_value(plan, digest, name)
    try:
        with m.Source(directory.path/name) as source:
            unused, actual = read_json(source)
    except FileNotFoundError:
        return False
    need(same(actual, expected), 'transaction marker differs: '+name)
    return True


def publish_marker(directory, plan, digest, name):
    if marker(directory, plan, digest, name):
        # A prior fsync may have failed after publishing this link.
        os.fsync(directory.fd)
        return
    # Complete marker bytes were fsynced with the prepared transaction. An
    # atomic no-overwrite link avoids a partially written marker on interruption.
    template = name + '.intent'
    with m.Source(directory.path/template) as source:
        unused, value = read_json(source)
        need(same(value,marker_value(plan,digest,name)), 'intent template differs')
        source.stable()
        os.link(template,name,src_dir_fd=directory.fd,dst_dir_fd=directory.fd,
                follow_symlinks=False)
        need(identity(os.stat(name,dir_fd=directory.fd,follow_symlinks=False)) ==
             identity(os.fstat(source.fd)), 'marker publication identity changed')
        os.fsync(directory.fd)
        need(marker(directory,plan,digest,name), 'marker publication missing')


@contextlib.contextmanager
def transaction(path, expected_sha256, owned_root):
    path, owned_root = m.absolute(path), m.absolute(owned_root)
    need(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}',expected_sha256),
         'explicit transaction SHA256 required')
    with m.Directory(owned_root) as owned, m.Directory(path) as directory, m.Source(path/'TRANSACTION.json') as source:
        fcntl.flock(owned.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        pin, plan = read_json(source)
        need(pin['sha256'] == expected_sha256, 'transaction manifest hash differs')
        keys = {'schema','transaction_id','transaction','directory_identity','parent_chain',
                'lock_identity','review','review_value','source_files',*LIMITS}
        need(type(plan) is dict and set(plan) == keys and plan['schema'] == TRANSACTION,
             'transaction schema or fields differ')
        need(same({k:plan[k] for k in LIMITS},LIMITS) and
             type(plan['transaction_id']) is str and re.fullmatch('[0-9a-f]{32}',plan['transaction_id']),
             'transaction claims or identity differ')
        need(plan['transaction'] == str(path) and
             plan['directory_identity'] == identity(os.fstat(directory.fd)) and
             plan['parent_chain'] == [list(x) for x in directory.chain[:-1]],
             'quarantine directory identity differs')
        need(plan['source_files'] == sources(), 'transaction sources changed')
        with m.Source(plan['review']['path']) as review_source:
            review_pin, v = read_json(review_source)
            need(review_pin == plan['review'] and same(v,plan['review_value']), 'review changed')
            root, backup = review_contract(v)
            need(root == owned_root and disjoint(path,root) and disjoint(path,backup),
                 'explicit owned root or quarantine boundary differs')
            lock = os.open('.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                           dir_fd=directory.fd)
            try:
                need(identity(os.fstat(lock)) == plan['lock_identity'] and
                     os.fstat(lock).st_size == 0, 'transaction lock identity differs')
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with backup_guard(v) as validate_backup:
                    def validate():
                        source.verify(pin); review_source.verify(review_pin)
                        directory.validate()
                        need(identity(os.fstat(directory.fd)) == plan['directory_identity'],
                             'quarantine identity changed')
                        need(identity(os.stat('.lock',dir_fd=directory.fd,follow_symlinks=False)) ==
                             plan['lock_identity'] and os.fstat(lock).st_size == 0,
                             'transaction lock changed')
                        need(plan['source_files'] == sources(), 'transaction sources changed')
                        validate_backup()
                    validate()
                    yield plan,v,directory,validate
                    validate()
            finally:
                os.close(lock)


def file_record(path):
    with m.Source(path) as source:
        row = source.pin()
        row['host_identity'] = dict(zip(
            ('device','inode','mode','size','mtime_ns','ctime_ns'),source.initial))
        st = os.fstat(source.fd)
        row['host_identity'].update(uid=st.st_uid,gid=st.st_gid)
        return row


def matches_file(actual, expected, *, renamed):
    need({k:actual[k] for k in ('bytes','sha256')} ==
         {k:expected[k] for k in ('bytes','sha256')}, 'file bytes changed')
    keys = ('device','inode','mode','size','mtime_ns','uid','gid') if renamed else tuple(expected['host_identity'])
    need(all(type(actual['host_identity'][k]) is type(expected['host_identity'][k]) and
             actual['host_identity'][k] == expected['host_identity'][k] for k in keys),
         'file identity changed')
    # Rename updates ctime. This one field is not compared with the pre-move
    # value after a durable intent; inode, mode, size, mtime and all bytes remain bound.


def state(plan, v, directory, digest):
    present = {n:marker(directory,plan,digest,n) for n in MARKERS}
    allowed = {'TRANSACTION.json','.lock'} | {n for n in MARKERS if present[n]}
    for name in MARKERS:
        with m.Source(directory.path/(name+'.intent')) as source:
            unused,value = read_json(source)
            need(same(value,marker_value(plan,digest,name)), 'intent template differs')
        allowed.add(name+'.intent')
    selected = {x['name']:x for x in v['selected']}
    allowed |= {x['quarantine_name'] for x in v['selected']}
    need(set(os.listdir(directory.fd)) <= allowed, 'unexpected quarantine entry')
    inventory, directories, chain = layout(Path(v['owned_root']))
    need(same(directories,v['directories']) and chain == v['root_chain'],
         'owned directory identity or subtree changed')
    current = {r['name']:r for r in inventory['files']}
    expected = {r['name']:r for r in v['inventory']['files']}
    need(current.keys() <= expected.keys(), 'unexpected file in owned root')
    positions = {}
    intended = present['APPLYING.json'] or present['ROLLBACK.json']
    for name, row in expected.items():
        if name not in selected:
            need(name in current, 'retained file is missing')
            matches_file(current[name],row,renamed=False)
            continue
        q = directory.path/selected[name]['quarantine_name']
        try:
            st = q.lstat()
            need(stat.S_ISREG(st.st_mode), 'quarantine payload must be regular')
            quarantined = True
        except FileNotFoundError:
            quarantined = False
        need((name in current) != quarantined, 'selected file must exist at exactly one endpoint')
        if quarantined:
            need(intended, 'quarantine payload has no durable intent')
            matches_file(file_record(q),row,renamed=True)
            positions[name] = 'quarantine'
        else:
            matches_file(current[name],row,renamed=intended)
            positions[name] = 'source'
    need(not present['COMMITTED.json'] or present['APPLYING.json'], 'commit lacks intent')
    need(not present['ROLLED-BACK.json'] or present['ROLLBACK.json'], 'rollback completion lacks intent')
    if present['COMMITTED.json'] and not present['ROLLBACK.json']:
        need(all(x=='quarantine' for x in positions.values()), 'committed files changed')
    if present['ROLLED-BACK.json']:
        need(all(x=='source' for x in positions.values()), 'rolled-back files changed')
    return present,positions


def move_one(plan, v, directory, item, reverse, hook):
    root = Path(v['owned_root'])
    relative = Path(item['name'])
    with m.Directory(root/relative.parent) as parent:
        source_dir,dest_dir = (directory,parent) if reverse else (parent,directory)
        source_name,dest_name = ((item['quarantine_name'],relative.name) if reverse
                                 else (relative.name,item['quarantine_name']))
        expected = next(r for r in v['inventory']['files'] if r['name']==item['name'])
        with m.Source(source_dir.path/source_name) as source:
            fcntl.flock(source.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            matches_file(file_record_from_open(source),expected,renamed=True)
            source_dir.validate(); dest_dir.validate()
            hook('before_move',item)
            source.stable()
            m.rename_new(source_dir.fd,source_name,dest_dir.fd,dest_name)
            hook('after_rename',item)
            os.fsync(source_dir.fd); os.fsync(dest_dir.fd)
            need(identity(os.stat(dest_name,dir_fd=dest_dir.fd,follow_symlinks=False)) ==
                 identity(os.fstat(source.fd)), 'moved filename identity changed')
            matches_file(file_record_from_open(source),expected,renamed=True)
            source_dir.validate(); dest_dir.validate()
            hook('after_sync',item)


def file_record_from_open(source):
    st = os.fstat(source.fd)
    need(stat.S_ISREG(st.st_mode), 'selected file is not regular')
    value = m.digest_fd(source.fd)
    need(m.signature(st) == m.signature(os.fstat(source.fd)), 'file changed during move check')
    value['host_identity'] = dict(zip(
        ('device','inode','mode','size','mtime_ns','ctime_ns'),m.signature(st)))
    value['host_identity'].update(uid=st.st_uid,gid=st.st_gid)
    return value


def sync_endpoints(v, directory):
    # Also sync endpoints of moves found on restart. A killed process may have
    # renamed a file but not yet fsynced either directory.
    for parent_name in sorted({str(Path(x['name']).parent) for x in v['selected']}):
        with m.Directory(Path(v['owned_root'])/parent_name) as parent:
            need(identity(os.fstat(parent.fd)) == v['directories'][parent_name],
                 'source parent changed before sync')
            os.fsync(parent.fd)
    os.fsync(directory.fd)


def operate(path, expected_sha256, owned_root, *, direction, _hook=lambda event,item:None):
    need(direction in ('apply','rollback','status'), 'unknown operation')
    with transaction(path,expected_sha256,owned_root) as (plan,v,directory,validate):
        present,positions = state(plan,v,directory,expected_sha256)
        moves = []
        if direction == 'apply':
            need(not present['ROLLBACK.json'], 'rollback has started; apply cannot reverse its direction')
            if not present['COMMITTED.json']:
                publish_marker(directory,plan,expected_sha256,'APPLYING.json')
                _hook('intent',None)
                for item in v['selected']:
                    validate(); unused,positions = state(plan,v,directory,expected_sha256)
                    if positions[item['name']] == 'source':
                        move_one(plan,v,directory,item,False,_hook); moves.append(item['name'])
                validate(); unused,positions = state(plan,v,directory,expected_sha256)
                need(all(x=='quarantine' for x in positions.values()), 'incomplete quarantine')
                sync_endpoints(v,directory)
                publish_marker(directory,plan,expected_sha256,'COMMITTED.json')
        elif direction == 'rollback':
            if not present['ROLLED-BACK.json']:
                publish_marker(directory,plan,expected_sha256,'ROLLBACK.json')
                _hook('intent',None)
                for item in reversed(v['selected']):
                    validate(); unused,positions = state(plan,v,directory,expected_sha256)
                    if positions[item['name']] == 'quarantine':
                        move_one(plan,v,directory,item,True,_hook); moves.append(item['name'])
                validate(); unused,positions = state(plan,v,directory,expected_sha256)
                need(all(x=='source' for x in positions.values()), 'incomplete rollback')
                sync_endpoints(v,directory)
                publish_marker(directory,plan,expected_sha256,'ROLLED-BACK.json')
        if direction != 'status':
            sync_endpoints(v,directory)
        validate(); present,positions = state(plan,v,directory,expected_sha256)
        label = ('rolled-back' if present['ROLLED-BACK.json'] else
                 'rolling-back' if present['ROLLBACK.json'] else
                 'committed' if present['COMMITTED.json'] else
                 'applying' if present['APPLYING.json'] else 'prepared')
        return dict(schema='si34-host-uninstall-result/1',state=label,
                    transaction_sha256=expected_sha256,owned_root=v['owned_root'],
                    positions=positions,moves_this_call=moves,**LIMITS)


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('review')
    for name in ('owned-root','container','backup','output','expected-uuid'):
        a.add_argument('--'+name,required=True)
    for name in ('program','preserve','quarantine-data'):
        a.add_argument('--'+name,action='append',default=[])
    a=sub.add_parser('prepare')
    for name in ('review','owned-root','transaction'):
        a.add_argument('--'+name,required=True)
    for cmd in ('apply','resume','rollback','status'):
        a=sub.add_parser(cmd)
        for name in ('transaction','expected-plan-sha256','owned-root'):
            a.add_argument('--'+name,required=True)
    a=p.parse_args()
    try:
        if a.command=='review':
            result=review(a.owned_root,a.container,a.backup,a.output,a.expected_uuid,
                          programs=a.program,data=a.quarantine_data,preserve=a.preserve)
        elif a.command=='prepare':
            result=prepare(a.review,a.owned_root,a.transaction)
        else:
            result=operate(a.transaction,a.expected_plan_sha256,a.owned_root,
                           direction='apply' if a.command=='resume' else a.command)
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError,m.PublishedError,subprocess.SubprocessError) as error:
        print(json.dumps(dict(error=str(error),operation_completed=False,
                              artifacts_retained=True,**LIMITS)),file=sys.stderr);return 1


if __name__=='__main__':
    raise SystemExit(main())

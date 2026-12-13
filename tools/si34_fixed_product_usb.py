#!/usr/bin/env python3
"""Exact 6c9587a capacity products over the original ordinary USB protocol.

This separately versioned contract addresses the observed 8B instruction
exhaustion for the 7.2 MB product pair. It cannot enlarge any historical v1-v4
contract or admit caller-selected files, remotes, models or firmware writes.
"""
import argparse
import json
from pathlib import Path

from si34_lifecycle_stock import pin
from run_si34_wfi_stock_v3 import (require, read_json, readback_receipts,
    check_readback_bounds, expected_actions)
from si34_fixed_seed_usb import (execution_budget as ordinary_budget,
    is_fixed, seed_receipt, scan_nand_audit)

USB_SCHEMA = 'si34-fixed-capacity-product-USB/1'
PRODUCT_COMMIT = '6c9587a7d66fad31b6bca689ffa21a37cc65da28'
MIB = 1024 * 1024
# Public identities only; no firmware, fonts or private media are distributed.
COMMON_IDENTITIES = {'build_identity': (1264, 'c943e1ec5f9bee535481cacbb8376d1c9415ab257fe94e2f12316d0d5076baca'),
 'family': (5169, '027e8e46fe8986fcc22784a8f5a2123bf49f8e4908aa3a1a5d6bb5db2f4471e3'),
 'payload': (7219126, '0e9a24b8252243ae0f50e118cdab5c64b4c1142e3b3f043bf34a9ad425a9d9fa')}
CAPACITY_IDENTITIES = {32: {'binding': (2473, '1b03f3eabdc6cccbca603ecefd7305dcf7a4db791860c76490ff211e4d750a7a'),
      'launcher_build': (50233, 'cab01d27b105b2677c4c4a7a19436682502645ad547cd60e0f07836ab66c6a23'),
      'promoter_build': (15154, 'a270aa94c9fffdd311f60634c36450d7a09cab96922d31603c627fdcbf54cd91'),
      'promotion_intent': (486, '87af4b06902df5b292e156c24be28e2914a1637d37e8b74f3e45b4dd66ae7fda'),
      'launcher': (75652, 'c76aa53ca4a65d4af8b2035136981781a211f207a5d0eecf673aa8e0ce05e710'),
      'promoter': (6404, 'a8737d7aadf974fa4e1a5717cf52f610054cb74097bc8ef518e1dbbcb615d727')},
 48: {'binding': (2473, '363bdf06b3d9dc4e508381ba624ae27a44d9d63781fc5fb980d02fe9a6234539'),
      'launcher_build': (50233, '1892d0fc2db33d8c0b86fb82ebbc6333202ddc983001fb2594b84812ce57f7e3'),
      'promoter_build': (15154, 'f3930e1f24daa5f98f7693fce95c084dd6b33c5772d7593f06d76a668a887a1e'),
      'promotion_intent': (486, '381d9adfead58438ec2b733e8f4ae28f10ffcccec257141407cc91a21f05a22f'),
      'launcher': (75652, '3185b5639acd15aa1d1a7c96d58461ad0e0b08395bda9fedd6bac515d97f9efc'),
      'promoter': (6404, '77197e7fbea074ee89122dd1c7f8febffc288d04b9ebd01ceee558dd3379c890')},
 64: {'binding': (2473, 'e2e8e7fd849e6b252e00a1d2504052f87721b637a4e4f6bb2d15d9f3536711ec'),
      'launcher_build': (50233, '95ace110bfcee38eb136839e531676952fdd7872a60097c022d1aa1b485bb518'),
      'promoter_build': (15154, 'c93ef0c71a68e0dc42cc9763f6547a4d2e83e8e21af66267321cf02f56f22bea'),
      'promotion_intent': (486, 'd9f4b64589f42a569881bad89aebc20815f8da0199bffb237f088bfb2174dd63'),
      'launcher': (75652, 'd5d18fb954baa60a5ab0c985253dba2fd59221941297b1f83acec91985d93297'),
      'promoter': (6404, '115050a11c40a15be901f50524e8320f27bb2ca6c596930cd78b0204f7510ffa')}}


def _exact(row, expected):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'} and
            type(row['path']) is str and type(row['bytes']) is int and
            (row['bytes'], row['sha256']) == expected, 'fixed product identity differs')
    path = Path(row['path'])
    require(path.is_absolute() and path.is_file() and
            not any(p.is_symlink() for p in (path, *path.parents)),
            'regular absolute product input required')
    require(pin(path) == row, 'fixed product input changed')
    return path


def validate_context(value):
    require(type(value) is dict and value.get('schema') == USB_SCHEMA and
            value.get('source_commit') == PRODUCT_COMMIT and
            type(value.get('capacity_mib')) is int and
            value['capacity_mib'] in CAPACITY_IDENTITIES,
            'explicit reviewed 6c fixed product capacity required')
    identities = {**COMMON_IDENTITIES, **CAPACITY_IDENTITIES[value['capacity_mib']]}
    require(set(value) == {'schema', 'source_commit', 'capacity_mib', *identities},
            'fixed product fields only; no caller-selected actions')
    paths = {role: _exact(value[role], expected) for role, expected in identities.items()}
    docs = {role: json.loads(paths[role].read_text()) for role in identities
            if role not in ('payload', 'launcher', 'promoter')}
    identity, family, binding = (docs[k] for k in ('build_identity', 'family', 'binding'))
    launcher, promoter, intent = (docs[k] for k in
                                  ('launcher_build', 'promoter_build', 'promotion_intent'))
    storage = binding['storage']
    require(identity['source_commit'] == PRODUCT_COMMIT and
            family['schema'] == 'si34-common-runtime-capacity-family/1' and
            storage['sectors'] * storage['sector_bytes'] == value['capacity_mib'] * MIB,
            'fixed product source/capacity mismatch')
    require(value['payload'] in identity['artifacts'] and family['runtime'] in identity['artifacts'] and
            family['image'] in identity['artifacts'], 'common runtime identity mismatch')
    matching = [x for x in family['capacities'] if x['binding'] == value['binding']]
    require(len(matching) == 1 and matching[0]['storage'] == storage,
            'capacity family/storage binding mismatch')
    require(launcher['capacity_family'] == value['family'] and
            launcher['capacity_binding'] == value['binding'] and
            launcher['storage_identity'] == storage and launcher['runtime'] == family['runtime'] and
            launcher['paired_payload'] == value['payload'] and
            value['launcher'] in launcher['artifacts'], 'Launcher/payload/capacity pairing mismatch')
    require(promoter['inputs']['binding'] == value['binding'] and
            promoter['inputs']['launcher_build'] == value['launcher_build'] and
            promoter['inputs']['runtime'] == family['runtime'] and
            promoter['inputs']['container'] == binding['inputs']['container'] and
            promoter['artifact'] == value['promoter'] and
            promoter['immutable_intent'] == value['promotion_intent'],
            'promoter/Launcher/capacity pairing mismatch')
    expected_new = dict(bytes=storage['file_bytes'], sectors=storage['sectors'],
                        uuid=storage['uuid'], sha256=storage['initial_container_sha256'])
    require(intent == dict(schema='si34-container-promotion-intent/1',
            binding_sha256=value['binding']['sha256'],
            launcher_sha256=value['launcher_build']['sha256'], new=expected_new, old=None,
            stage='/documents/phoe-os.pnsc.tns', target='/phoe-os.pnsc',
            backup='/phoe-os.previous.pnsc.tns') and
            promoter['new_container'] == expected_new and promoter['expected_old_container'] is None,
            'fresh ordinary promotion intent differs')
    return value


def validate_usb(value):
    identity = validate_context(value)
    remotes = ('/phoenirvana/payload.pncz.tns',
               '/phoenirvana/launcher-r%d.tns' % value['capacity_mib'], '/q34install.tns')
    send, get = [], []
    for index, (role, remote) in enumerate(zip(('payload', 'launcher', 'promoter'), remotes)):
        item = value[role]
        send.append(dict(local=item['path'], remote=remote))
        get.append(dict(remote=remote, name='readback-%d.tns' % index,
                        expected=item, max_bytes=item['bytes']))
    identities = {**COMMON_IDENTITIES, **CAPACITY_IDENTITIES[value['capacity_mib']]}
    return dict(schema=USB_SCHEMA, identity=identity, send=send, get=get,
                inputs={'product_'+role: value[role] for role in identities})


def execution_budget(contract, seconds=None, wall_seconds=None, rss_mib=None):
    if contract is None:
        return ordinary_budget(None, seconds, wall_seconds, rss_mib)
    require(contract.get('schema') == USB_SCHEMA, 'fixed product contract required')
    budget = dict(guest_seconds=120, instructions=12000000000, wall_seconds=600,
        rss_mib=768, nand_audit_bytes=256*MIB, minimum_free_mib=1536,
        disk_floor_mib=1050, minimum_mem_available_mib=1536,
        runtime_mem_floor_mib=256, nand_audit_max_sites=65536)
    require(all(v is None or type(v) is int and v == budget[k]
                for k,v in (('guest_seconds', seconds), ('wall_seconds', wall_seconds),
                            ('rss_mib', rss_mib))), 'exact fixed product resource budget required')
    return budget


def product_receipt(contract, clean):
    if contract is None:
        return None
    return dict(capacity_mib=contract['identity']['capacity_mib'], source_commit=PRODUCT_COMMIT,
        complete_full_readbacks_verified=bool(clean), ordinary_continuation_allowed=bool(clean),
        filesystem_or_installation_qualified=False, physical_execution=False)


def parent_context(parent, parent_plan, contract):
    require(parent.get('clean') is True and
            set(parent.get('paired_state') or {}) == {'snapshot', 'media'},
            'completed clean paired parent required')
    previous = parent_plan.get('USB_contract')
    if contract is not None:
        require(parent.get('schema') == 'si34-wfi-stock-segment/4' and is_fixed(previous) and
                previous['phase'] == 'verify-get' and
                parent.get('seed_transfer') == seed_receipt(previous, True),
                'product upload requires a completed independent v4 seed GET')
        identity = contract['identity']
        require(previous['capacity_mib'] == identity['capacity_mib'] and
                previous['binding'] == identity['binding'], 'product/verified seed capacity mismatch')
        binding = json.loads(Path(identity['binding']['path']).read_text())
        require(previous['seed'] == binding['inputs']['container'],
                'product/verified seed bytes mismatch')
        return identity
    require(parent.get('schema') == 'si34-wfi-stock-segment/5',
            'ordinary v5 UI requires its completed product parent')
    identity = validate_context(parent.get('product_context'))
    require(parent.get('product_transfer') == product_receipt(previous, True),
            'pending product transfer cannot continue as ordinary UI')
    if previous is not None:
        require(previous == validate_usb(parent_plan['ordinary_USB_actions']) and
                previous['identity'] == identity, 'completed product parent identity differs')
    return identity


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build', type=Path, required=True)
    ap.add_argument('--binding', type=Path, required=True)
    ap.add_argument('--capacity-mib', type=int, choices=(32,48,64), required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args(); n = a.capacity_mib
    paths = dict(build_identity=a.build/'BUILD-IDENTITY.json', family=a.build/'CAPACITY-FAMILY.json',
        binding=a.binding, launcher_build=a.build/('launcher-%d' % n)/'BUILD.json',
        promoter_build=a.build/('install-%d' % n)/'BUILD.json',
        promotion_intent=a.build/('install-%d' % n)/'INTENT.json',
        payload=a.build/'payload.pncz.tns',
        launcher=a.build/('launcher-%d' % n)/'launcher-live-vfs-experimental.tns',
        promoter=a.build/('install-%d' % n)/'si34-promote.tns')
    value = dict(schema=USB_SCHEMA, source_commit=PRODUCT_COMMIT, capacity_mib=n,
                 **{role: pin(path) for role,path in paths.items()})
    validate_usb(value)
    with a.output.open('x') as f: f.write(json.dumps(value, indent=2)+'\n')


if __name__ == '__main__':
    main()

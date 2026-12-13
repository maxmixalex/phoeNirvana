"""Host-only contract counterexamples; no model, real NAND or guest execution."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import si34_nest_cut_6c as cut


def summary(boundary):
    regs = [0]*16
    regs[15] = cut.STOP_PCS[boundary]
    return dict(stop_reason='stop-pc', pc=regs[15], registers=regs, halted_exception=-1,
        model='cm-cas', product=0x110, ram_mib=32, sram_bytes=0x20000,
        cm_identity_profile=dict(name='observed-cm-cas-20261205', asic_900a0000=0x10000101,
            user_hi_900a002c=0x8c001cc4, user_lo_900a0028=2), snapshot_write_version=0x504e0306,
        canonical_model_profile='si34-cm-power-functional-v2',
        cm_power_functional=dict(profile='si34-cm-power-functional-v2', faults=0), unsupported_accesses=0,
        fault_state=dict(address=0, data_status=0, instruction_status=0),
        machine_resets=0, scheduler_resets=0, cpsr=0x33, ttbr=0xa4004000,
        usb_actions=[], usb_host=dict(pending_actions=0), instructions=200)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def file(self, name, data):
        p = self.root/name
        p.write_bytes(data)
        return cut.pin(p)

    def json(self, name, data):
        return self.file(name, json.dumps(data).encode())

    def case(self, boundary=cut.BEFORE):
        files = [dict(name=n, content=self.file(n, ('synthetic host-only '+n).encode())) for n in cut.NAMES]
        storage = self.json('storage.json', dict(storage=dict(uuid='20'*16, transaction_protocol=1, sectors=8192)))
        return dict(boundary=boundary, files=files, storage=storage)

    def evidence(self, boundary=cut.BEFORE):
        case = self.case(boundary)
        s = summary(boundary)
        tree_expected = cut.expected_trees(case)[0]
        total = sum(x['content']['bytes'] for x in case['files'])
        queue, docs = 'A:\\Documents\\phoeNirvana\\nest\\', 'A:\\Documents\\'
        roots = hashlib.sha256(bytes.fromhex('20'*16)+queue.encode()+b'\0'+
            b'phoeNirvana Nest route 1\0'+struct.pack('<I', 1)+docs.encode()+b'\0').digest()
        base = queue[:-5]+'.pnnest-2-'+hashlib.sha256(roots+cut.ROOT.encode()+b'\0').hexdigest()+'-'
        record = bytearray(544)
        struct.pack_into('<8I', record, 0, 0x314a4e50 if boundary == cut.BEFORE else 0x31414e50,
            1, 3 if boundary == cut.BEFORE else 5, 2, 2, total, 3, 1)
        record[32:48] = bytes.fromhex('20'*16)
        struct.pack_into('<IIQ', record, 48, 83, 5 if boundary == cut.BEFORE else 9, 30)
        record[64:96] = roots
        record[128:160] = bytes.fromhex(tree_expected['digest'])
        record[160:160+len(cut.ROOT)] = cut.ROOT.encode()
        heads = ['11'*32, '22'*32, '33'*32, '00'*32]
        record[416:448] = bytes.fromhex(heads[1] if boundary == cut.BEFORE else heads[2])
        record[512:] = hashlib.sha256(record[:512]).digest()
        if boundary == cut.BEFORE: heads[2] = record[512:].hex()
        lease = dict(active=1, drive_acquired=1, owner_entered=1, preemption_changed=1, stage=4,
            result=0, release_fault=0, teardown_transferred=0, task=0x10010000, drive=0x10020000,
            mount=0x10030000, volume=0x10040000, handle=2)
        sync = dict(lease)
        sync.update(commit_called=1, commit_status=0, lock_status=0, vfs_release=0,
                    list_lock=1, drive_lock=1, list_release=1, drive_release=1)
        v = dict(basic=dict(last_transfer=dict(active=1, direction=2, target_sequence=9),
            host=dict(authority_header_valid=True, roots_legal=True, source_enabled=True,
                destination_enabled=True, fixed_route=1, queue_path=queue, documents_path=docs),
            retained_handoff=dict(valid=True), verified_readonly_bytes=dict(nest_bytes=123)),
            route=1, resident_route=1, direction=2, root=cut.ROOT, guest_root=cut.QUEUE,
            recovery=0 if boundary == cut.BEFORE else 1,
            recovery_request=0 if boundary == cut.BEFORE else 2,
            guest_path=cut.QUEUE+'/'+cut.ROOT+('' if boundary == cut.BEFORE else '/a.tns'),
            tree=dict(inventory=tree_expected['inventory'], files=2, directories=1, bytes=total,
                depth=0, entries=3 if boundary == cut.BEFORE else 2,
                path=cut.ROOT+('' if boundary == cut.BEFORE else '/a.tns'), name='a.tns'),
            lease=lease, sync=sync, current_task=lease['task'], execute_task=lease['task'],
            drive_owner=lease['task'], task_preemption=0, drive_owner_depth=1, drive_volume=lease['volume'],
            expected_api=0x11e09c70, expected_lease=0x11e00155,
            expected_commit=0x11e02471, expected_finish=0x11e008b5,
            resident_stats=dict(initialized=1, mounted=1, busy=0, fault=0), lifecycle=2,
            source=dict(busy=0, faulted=0, opened=8, closed=8, lease=0x11e00155, owner=0, epoch=83),
            authorization_in_progress=0,
            destination=dict(root=docs, tree_target=docs+cut.ROOT, digest=tree_expected['digest'],
                api=0x11e09c70, lease=0x11e00155, owner=0, epoch=83, busy=0, state=5, durable=1,
                fd=-1, native_status=0, tree_active=0, tree_failed=0, cursor_live=0, recovery=0,
                tree_expected=2, tree_completed=2, last_sequence=9),
            journal=dict(root=queue, name=cut.ROOT, digest=tree_expected['digest'], api=0x11e09c70,
                lease=0x11e00155, commit=0x11e02471, finish_barrier=0x11e008b5, owner=0, epoch=83,
                phase=3, active=1, faulted=0, cleanup_only=0, direction=2, kind=2, bytes=total,
                entries=3, writer=-1, reader=-1, opened=9, closed=9, uuid='20'*16, route=1,
                roots=roots.hex(), route_roots=roots.hex(), record=record.hex(), readback=record.hex(),
                heads=heads, previous=heads[2], base=base,
                path=base+('2.jrn' if boundary == cut.BEFORE else 'a.jrn'),
                authorization_mask=0 if boundary == cut.BEFORE else 1, stamp=record[48:64].hex()),
            commit=dict(state=2, result=0, epoch=83, descriptor=8, anchor_descriptor=3,
                file=0x11010000, anchor_file=0x11020000, context=0x11030000, file_flags=4, policy=0xfa7,
                flush_before=7, flush_after=8, completion_before=8, completion_after=9, controller=0x20, nand=0x40),
            wire=dict(sequence=9, status=0, native_status=0, state=5, source_delete_allowed=1,
                      operation=9 if boundary == cut.BEFORE else 35, digest=tree_expected['digest']),
            tree_address=0x11705320, root_address=0x11705220, callback_ops=[1,2,3,4,5],
            expected_ops=[1,2,3,4,5], saved_callback_return=0x116ff951)
        if boundary == cut.BEFORE:
            s['registers'][0] = v['tree_address']; s['registers'][3] = v['root_address']
        return v, case, s

    def export(self):
        start = cut.PROTECTED
        rows = [dict(kind='audit-start', schema='legacy-cm-nand-audit/2-mva-runs'),
            dict(kind='mutation-intent', seq=1, operation='program', write_enabled=True,
                raw_offset=start, bytes=2, row=2048, column=0, block=32, pc_raw=0x10300000),
            dict(kind='mutation-committed', seq=2, row=2048, column=0, value=0x10, state=0x80, pc_raw=0x10300000),
            dict(kind='delta-export-complete', dirty_blocks=1, raw_block_bytes=cut.BLOCK),
            dict(kind='summary', program_attempts=1, erase_attempts=0),
            dict(kind='cp15-run-coverage', encoding='mva-u32-step1024-v1', observed_hooks=0,
                compressed_hooks=0, run_records=0, pending_hooks=0,
                scope='pre-effect-observations-not-confirmed-execution', guest_semantics_changed=False),
            dict(kind='audit-coverage', complete=True, overflow=False, maximum_sites_per_map=65536)]
        delta = self.root/'final.delta'
        delta.write_bytes(b'PNDELTA1'+struct.pack('<4I', 2112, 65536, 6, 1)+struct.pack('<I', 32)+bytes(cut.BLOCK))
        audit = self.root/'nand.jsonl'
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows))
        return audit, delta, rows

    def test_exact_fixed_identity_cannot_be_replaced(self):
        tiny = self.file('wrong.elf', b'wrong candidate')
        with self.assertRaisesRegex(ValueError, 'wrong fixed 6c'):
            cut.fixed('nest_elf', tiny)
        with self.assertRaisesRegex(ValueError, 'only original strict'):
            cut.reader_for(cut.RESULT_SCHEMA)

    def test_identity_pin_rejects_symlink_and_changed_bytes(self):
        row = self.file('source', b'abc')
        p = self.root/'alias'; p.symlink_to(row['path'])
        fake = dict(row, path=str(p))
        with self.assertRaisesRegex(ValueError, 'non-symlink'):
            cut.checked(fake)
        Path(row['path']).write_bytes(b'abd')
        with self.assertRaisesRegex(ValueError, 'changed input'):
            cut.checked(row)
        self.assertIn('source', cut.input_failures({'source': row}))
        Path(row['path']).unlink()
        self.assertIn('source', cut.input_failures({'source': row}))

    def test_pc_stop_is_not_an_exception_or_budget_stop(self):
        s = summary(cut.BEFORE)
        cut.model_summary(s, cut.BEFORE)
        for field, value in [('stop_reason', 'instruction-limit'), ('halted_exception', 0),
                             ('pc', 0x1170063c), ('instructions', cut.BUDGET['instructions'])]:
            wrong = copy.deepcopy(s); wrong[field] = value
            with self.assertRaises(ValueError): cut.model_summary(wrong, cut.BEFORE)

    def test_new_target_before_cleanup_has_exact_two_file_receipt(self):
        v, case, s = self.evidence()
        proof = cut.check_boundary(v, case, s)
        self.assertFalse(proof['ordinary_clean'])
        self.assertIsNone(proof['deleted_file_with_successful_sync'])
        for target, field, value in [('journal', 'name', 'unrelated'), ('destination', 'tree_target', 'A:\\other'),
                                     ('journal', 'digest', '00'*32), ('tree', 'entries', 4)]:
            wrong = copy.deepcopy(v); wrong[target][field] = value
            with self.assertRaises(ValueError): cut.check_boundary(wrong, case, s)

    def test_second_boundary_requires_fresh_authority_and_successful_sync(self):
        v, case, s = self.evidence(cut.AFTER)
        proof = cut.check_boundary(v, case, s)
        self.assertEqual(proof['deleted_file_with_successful_sync'], 'a.tns')
        self.assertEqual(proof['still_unvisited_file'], 'b.tns')
        for target, field, value in [('journal', 'authorization_mask', 0), ('sync', 'commit_status', -1),
                                     ('lease', 'release_fault', 1), ('tree', 'entries', 3)]:
            wrong = copy.deepcopy(v); wrong[target][field] = value
            with self.assertRaises(ValueError): cut.check_boundary(wrong, case, s)
        s['registers'][0] = 0xffffffff
        with self.assertRaises(ValueError): cut.check_boundary(v, case, s)

    def test_unrelated_route_cannot_use_a_correct_shared_pc(self):
        v, case, s = self.evidence()
        v['route'] = 2
        with self.assertRaisesRegex(ValueError, 'unrelated Nest'):
            cut.check_boundary(v, case, s)

    def test_export_pairs_mutations_instead_of_only_counting(self):
        audit, delta, rows = self.export()
        self.assertTrue(cut.scan_export(str(audit), str(delta))['exact_mutation_pairs'])
        rows[2]['row'] += 1
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows))
        with self.assertRaisesRegex(ValueError, 'preceding intent'):
            cut.scan_export(audit, delta)

    def test_truncated_footer_or_delta_is_never_accepted(self):
        audit, delta, rows = self.export()
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows[:-1]))
        with self.assertRaisesRegex(ValueError, 'incomplete NAND'):
            cut.scan_export(audit, delta)
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows))
        delta.write_bytes(delta.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'block length'):
            cut.scan_export(audit, delta)

    def test_wrong_delta_export_and_protected_write_are_rejected(self):
        audit, delta, rows = self.export()
        rows[3]['dirty_blocks'] = 2
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows))
        with self.assertRaisesRegex(ValueError, 'delta footer'):
            cut.scan_export(audit, delta)
        rows[3]['dirty_blocks'] = 1; rows[1]['raw_offset'] = 0; rows[1]['row'] = rows[1]['block'] = 0
        rows[2]['row'] = 0
        audit.write_text(''.join(json.dumps(x)+'\n' for x in rows))
        with self.assertRaisesRegex(ValueError, 'ordinary data'):
            cut.scan_export(audit, delta)

    def test_ui_and_argv_never_expose_state_edit_or_arbitrary_pc(self):
        keys = [[100000, 1, 2, 1], [200000, 1, 2, 0]]
        cut.ordinary_inputs(keys, [])
        with self.assertRaises(ValueError): cut.ordinary_inputs(keys[:1], [])
        with self.assertRaises(ValueError): cut.ordinary_inputs([], [[100, float('nan'), 0, 0, 0]])
        inputs = {k:dict(path='/'+k) for k in ('binary', 'boot1', 'fixed_time', 'snapshot')}
        argv, env = cut.invocation(inputs, dict(boundary=cut.BEFORE), self.root, keys, [])
        self.assertEqual(argv[argv.index('--stop-pc')+1], '0x116ff7d8')
        self.assertFalse(any(x in argv for x in ('--entry', '--load', '--set-reg', '--redirect-pc', '--send-file')))
        self.assertFalse(any(k.startswith('PN_SI34') for k in env))

    def test_actual_pc_watch_records_and_applied_event_fields(self):
        trace = self.root/'trace.jsonl'
        trace.write_text(json.dumps(dict(kind='pc-watch', hit=1, width=2, pc=cut.WATCHES[0]))+'\n')
        s = summary(cut.BEFORE)
        s['pc_watches'] = [dict(pc=pc, hits=int(i == 0), records=int(i == 0)) for i, pc in enumerate(cut.WATCHES)]
        s['timed_key_events'] = [dict(requested_ns=100000000, row=1, col=2, pressed=True, applied=True),
                                 dict(requested_ns=200000000, row=1, col=2, pressed=False, applied=False)]
        s['timed_touch_events'] = []
        keys = [[100000,1,2,1], [200000,1,2,0]]
        cut.check_trace_and_inputs(trace, s, dict(boundary=cut.BEFORE), keys, [])
        s['pc_watches'][0]['hits'] = 2
        with self.assertRaisesRegex(ValueError, 'unrelated earlier'):
            cut.check_trace_and_inputs(trace, s, dict(boundary=cut.BEFORE), keys, [])


if __name__ == '__main__':
    unittest.main()

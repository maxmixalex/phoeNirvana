"""Merge seam controls with tiny host files; no compiler, native or guest run."""
from contextlib import ExitStack
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
import report_si34_native_save as save_report
import si34_save_receipt_abi as current_abi
import observe_si34_unified_endpoint as observer
import review_si34_cm_power_functional as power
from phoeplatform import storage
from si34_source_evidence_mapping import SourceEvidenceMapping
from si34_capacity_binding_relocation import CapacitySourceRelocation


class ReachedBoundary(Exception):
    pass


class SaveLayoutModes(unittest.TestCase):
    def test_historical_helper_has_exact_original_bytes(self):
        raw = save_report.HISTORICAL_LAYOUT_HELPER_PATH.read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), save_report.HISTORICAL_LAYOUT_HELPER)
        self.assertNotEqual(save_report.HISTORICAL_LAYOUT_HELPER_PATH, Path(current_abi.__file__))

    def test_current_and_historical_modes_are_mutually_exclusive(self):
        with patch.object(current_abi, 'module_layout', side_effect=AssertionError('must not compile')):
            with self.assertRaisesRegex(ValueError, 'mutually exclusive'):
                save_report.elf_layout({}, {}, {}, layout_compiler=Path('/not-a-compiler'))

    def test_explicit_current_compiler_reaches_current_helper(self):
        headers = {**save_report.ABI_HEADERS, **save_report.NARROW_ABI_HEADERS,
                   **save_report.QUEUE_ABI_HEADERS, **save_report.TEMP_ABI_HEADERS,
                   **save_report.PATH_CONTRACT_HEADERS}
        module = dict(staging_strategy='serialize-without-drive-serial-lease-v1',
                      sources=[dict(path=n, sha256=h) for n, h in headers.items()])
        compiler = Path('/explicit-reviewed-compiler')
        with patch.object(current_abi, 'module_layout', side_effect=ReachedBoundary) as call:
            with self.assertRaises(ReachedBoundary):
                save_report.elf_layout(module, {'pnq_cm24': 1, 'pnft_cm24': 2}, layout_compiler=compiler)
        call.assert_called_once_with(module, True, True, layout_compiler=compiler)


class ProfileMappingBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='source91-profile-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.inputs = {}
        for name in ('container', 'resource_profile', 'logical_volume', 'logical_proof'):
            p = self.base/name
            p.write_text(json.dumps(dict(schema='phoe-resource-profile/4-python-libraries')))
            self.inputs[name] = storage.pin(p)

    def test_v4_rejects_both_historical_mapping_types_before_verification(self):
        import si34_manage
        import lean.python_library_profiles as libraries
        for cls in (SourceEvidenceMapping, CapacitySourceRelocation):
            mapping = object.__new__(cls)
            mapping.repo = storage.ROOT
            with self.subTest(cls=cls.__name__), patch.object(cls, 'finish', return_value={}), \
                    patch.object(libraries, 'verify', side_effect=AssertionError('must reject before profile verification')), \
                    patch.object(si34_manage, 'inspect', side_effect=AssertionError('no native inspection')):
                with self.assertRaisesRegex(ValueError, 'does not admit historical source relocation'):
                    storage._capacity_inputs(self.inputs, source_relocation=mapping)

    def test_v4_without_mapping_selects_new_profile_parser(self):
        import lean.python_library_profiles as libraries
        import lean.resource_profiles as legacy
        with patch.object(libraries, 'verify', side_effect=ReachedBoundary) as call, \
                patch.object(legacy, 'verify', side_effect=AssertionError('wrong legacy parser')):
            with self.assertRaises(ReachedBoundary):
                storage._capacity_inputs(self.inputs)
        call.assert_called_once_with(Path(self.inputs['resource_profile']['path']))

    def test_seeded_v4_cannot_bypass_mapping_boundary(self):
        import si34_log_seed
        inputs = dict(self.inputs)
        inputs['seed_application'] = inputs.pop('logical_proof')
        with patch.object(si34_log_seed, 'verify_application', side_effect=AssertionError('must reject before seed proof')):
            with self.assertRaisesRegex(ValueError, 'does not admit historical source relocation'):
                storage._seeded_inputs(inputs, source_relocation=object())


class EndpointDispatch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='source91-endpoint-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.run = self.base/'run.json'
        self.runtime = self.base/'runtime.json'
        self.runtime.write_text('{"reserved_end": 0}')
        self.plan = self.base/'plan.json'
        self.plan.write_text('{"runner": {}, "helper_sources": []}')
        self.record = dict(schema='si34-ordinary-lifecycle-segment/1', accepted=True, clean=True,
                           returncode=0, NAND_audit_complete=True, plan={}, summary={},
                           paired_state=dict(snapshot={}, media={}))

    def invoke(self, record, *, base=None, gate=None, reader=None):
        self.run.write_text(json.dumps(record))
        with ExitStack() as stack:
            stack.enter_context(patch.object(observer, 'pinned', return_value=self.plan))
            stack.enter_context(patch.object(observer, 'pin', return_value={}))
            read = stack.enter_context(patch.object(observer, 'read_ram', return_value=(b'', {})))
            stack.enter_context(patch.object(observer, 'RAM', side_effect=ReachedBoundary))
            if gate is not None:
                stack.enter_context(patch.dict(sys.modules, {'si34_ordinary_endpoint_admission': gate}))
            if reader is not None:
                stack.enter_context(patch.dict(sys.modules, reader))
            with self.assertRaises(ReachedBoundary):
                observer.observe(self.run, self.runtime, set(), compact_base=base)
            return read.call_count

    def test_legacy_and_schema2_have_distinct_admission(self):
        calls = []
        gate = types.SimpleNamespace(admit_schema2=lambda *a: calls.append(a) or object())
        self.assertEqual(self.invoke(self.record, gate=gate), 1)
        self.assertEqual(calls, [])
        self.record['schema'] = 'si34-ordinary-lifecycle-segment/2'
        self.assertEqual(self.invoke(self.record, gate=gate), 1)
        self.assertEqual(len(calls), 1)

    def test_schema2_admission_failure_is_not_legacy_fallback(self):
        self.record['schema'] = 'si34-ordinary-lifecycle-segment/2'
        def reject(*args):
            raise ValueError('admission denied')
        gate = types.SimpleNamespace(admit_schema2=reject)
        with self.assertRaisesRegex(ValueError, 'admission denied'):
            self.invoke(self.record, gate=gate)

    def test_power_calls_only_its_reader(self):
        self.record['schema'] = 'si34-wfi-stock-segment/1'
        calls = []
        reader = types.SimpleNamespace(read_endpoint=lambda *a: calls.append(a) or (b'', b'', {}))
        self.assertEqual(self.invoke(self.record, reader={'read_si34_power_endpoint': reader}), 0)
        self.assertEqual(len(calls), 1)

    def test_compact_requires_explicit_base_and_exact_overlay(self):
        self.record.update(schema='si34-compact-ordinary-lifecycle-segment/1', inputs={}, cumulative_overlay={'exact': True})
        self.record['paired_state']['snapshot_verification'] = {'checked': True}
        calls = []
        gate = types.SimpleNamespace(compact_gate=lambda r: calls.append(r))
        pair = dict(overlay={'exact': True}, snapshot_verification={'checked': True}, base={}, delta={})
        reader = types.SimpleNamespace(read_compact_ram=lambda *a: (b'', {'pair': pair}))
        modules = {'report_si34_ordinary_native_save': gate, 'si34_compact_pair': reader}
        with self.assertRaisesRegex(ValueError, 'explicit cold base'):
            self.invoke(self.record, reader=modules)
        self.assertEqual(self.invoke(self.record, base=self.base/'cold', reader=modules), 0)
        pair['overlay'] = {'wrong': True}
        with self.assertRaisesRegex(ValueError, 'overlay/snapshot proof differs'):
            self.invoke(self.record, base=self.base/'cold', reader=modules)
        self.assertEqual(len(calls), 3)

    def test_unknown_schema_and_unrelated_cold_base_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'only valid for a compact'):
            self.invoke(self.record, base=self.base/'cold')
        self.record['schema'] = 'si34-unreviewed-endpoint/1'
        with self.assertRaisesRegex(ValueError, 'accepted ordinary endpoint'):
            self.invoke(self.record)


class PowerReaderSemantics(unittest.TestCase):
    def test_actual_reader_checks_extension_before_cpu_or_ram(self):
        header = struct.pack('<II', 0xcafebee0, 0x504e0306).ljust(1032, b'\0')
        identity = struct.pack('<8I', 0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0)
        nand = struct.pack('<BBHB3xI', 0xec, 0xa1, 2112, 6, 65536).ljust(4232, b'\0')
        class PrefixOnly(io.BytesIO):
            def read(self, size=-1):
                if self.tell() == len(self.getbuffer()):
                    raise ReachedBoundary('CPU and RAM deliberately absent')
                return super().read(size)
        for count in (0, 3, 5, 6):
            stream = PrefixOnly(header + identity + nand + struct.pack('<4I', 0x31434e50, 1, count, 0))
            with self.subTest(count=count), patch.object(power, 'pin', return_value={}), \
                    patch.object(power.gzip, 'open', return_value=stream):
                expected = ReachedBoundary if count <= 5 else AssertionError
                with self.assertRaises(expected):
                    power.observe(Path('/host-only-short-prefix'), {})

    def test_nand_extension_preserves_version_and_supports_five(self):
        for count in (0, 3, 5):
            self.assertEqual(power.validate_nand_extension((0x31434e50, 1, count, 0)), count)
        for value in ((0x31434e50, 1, 6, 0), (0, 1, 3, 0),
                      (0x31434e50, 2, 3, 0), (0x31434e50, 1, 3, 1)):
            with self.assertRaises(AssertionError):
                power.validate_nand_extension(value)

    def test_full_cpsr_uses_all_four_independent_flags(self):
        for flags in ((0,0,0,0), (1,0,0,0), (0,1,0,0), (0,0,1,0), (0,0,0,1), (1,1,1,1)):
            cpu = bytearray(204)
            struct.pack_into('<I', cpu, 64, 0xd3)
            cpu[68:72] = bytes(flags)
            low, full = power.cpu_status(cpu)
            self.assertEqual(low, 0xd3)
            self.assertEqual(full, 0xd3 | sum(value << bit for value, bit in zip(flags, (31,30,29,28))))
            power.cpu_matches_metadata({'PC': 4, 'CPSR': full}, {'pc': 4, 'cpsr': full})
            with self.assertRaises(AssertionError):
                power.cpu_matches_metadata({'PC': 4, 'CPSR': full}, {'pc': 4, 'cpsr': full ^ (1 << 31)})


if __name__ == '__main__':
    unittest.main()

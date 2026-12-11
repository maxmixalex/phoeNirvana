import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import struct
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import prepare_host_installed_ui as subject
from host_evidence_resolver import parse_json


class RequestComponents(unittest.TestCase):
    def test_first_observation(self):
        ui = dict(seconds=5, events=[], frames=[2, 4])
        original = copy.deepcopy(ui)
        compiled = subject.compile_ui(ui)
        self.assertEqual(compiled["keys"], [])
        self.assertEqual(compiled["touch"], [])
        self.assertEqual(compiled["frames_us"], [2000000, 4000000])
        self.assertEqual(ui, original)

    def test_general_ninety_second_range(self):
        for seconds in (1, 5, 12, 90):
            subject.compile_ui(dict(seconds=seconds, frames=[seconds]))
        for seconds in (0, 91, True, 5.0):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                subject.compile_ui(dict(seconds=seconds))

    def test_real_keyboard_chord_and_lead(self):
        actual = subject.compile_ui(dict(seconds=5, events=[dict(at=1, keys=["ctrl", "s"])]))
        self.assertEqual(actual["keys"], [[1000000,7,9,1], [1080000,1,6,1],
                                          [1170000,1,6,0], [1250000,7,9,0]])

    def test_unbalanced_and_overlapping_keys_rejected(self):
        for ui in [dict(seconds=1, events=[dict(at=.95, keys=["enter"])]),
                   dict(seconds=3, events=[dict(at=1, hold=1, keys=["s"]),
                                           dict(at=1.1, keys=["s"])])]:
            with self.subTest(ui=ui), self.assertRaises(ValueError):
                subject.compile_ui(ui)

    def test_unknown_ui_interventions_rejected(self):
        for key,value in [("document_exports", []), ("get_candidate", False),
                          ("watch_pc", []), ("stop_before_pc", 0x10000000),
                          ("argv", []), ("environment", {}), ("entry", 0),
                          ("guest_seconds", 5)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.compile_ui(dict(seconds=5, **{key:value}))

    def test_bad_event_forms_rejected(self):
        for event in [dict(at=1, keys=["s"], text="s"), dict(at=1),
                      dict(at=True, keys=["s"]), dict(at=1, keys="s"),
                      dict(at=1, keys=["s"], extra=0), dict(at=1, text=""),
                      dict(at=1, text="s", interval=0)]:
            with self.subTest(event=event), self.assertRaises((ValueError, KeyError)):
                subject.compile_ui(dict(seconds=5, events=[event]))

    def test_nonfinite_input_rejected(self):
        for value in (float("nan"), float("inf"), -float("inf")):
            for ui in (dict(seconds=5, frames=[value]),
                       dict(seconds=5, events=[dict(at=value, keys=["s"])]),
                       dict(seconds=5, touch=[[1,value,0,1,0]])):
                with self.subTest(ui=ui), self.assertRaises(ValueError):
                    subject.compile_ui(ui)
        for token in ("1e999", "-1e999"):
            with self.assertRaises(ValueError):
                parse_json(('{"seconds":5,"frames":['+token+']}').encode())

    def test_touch_uses_original_coordinate_semantics(self):
        value = subject.compile_ui(dict(seconds=5, touch=[[1,.25,.75,1,1], [2,.25,.75,0,0]]))
        self.assertEqual(value["touch"], [[1000000,.25,.75,1,1], [2000000,.25,.75,0,0]])

    def test_touch_rejects_invalid_or_rounded_outside(self):
        for row in ([5,0,0,1,0], [4.9999999,0,0,1,0], [1,1.1,0,1,0],
                    [1,0,-.1,1,0], [1,0,0,True,0], [1,0,0,2,0], [1,0,0,1]):
            with self.subTest(row=row), self.assertRaises(ValueError):
                subject.compile_ui(dict(seconds=5, touch=[row]))
        with self.assertRaises(ValueError):
            subject.compile_ui(dict(seconds=5, touch=[[2,0,0,0,0], [1,0,0,0,0]]))

    def test_frame_order_and_bounds(self):
        for frames in ([0], [5.000001], [4,2], [2,2], [0.00000001], [True]):
            with self.subTest(frames=frames), self.assertRaises(ValueError):
                subject.compile_ui(dict(seconds=5, frames=frames))

    def test_new_future_does_not_create_anything(self):
        with tempfile.TemporaryDirectory() as d:
            root = str(Path(d).resolve())
            result = subject.future_paths(root, "observed-r1")
            self.assertEqual(result["run"], root+"/observed-r1/segment")
            self.assertFalse(Path(result["root"]).exists())
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_future_collisions_and_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); (root/"occupied").mkdir()
            for name in ("occupied", "..", "../outside", "/absolute", "a/b", "", ".hidden"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    subject.future_paths(str(root), name)
            (root/"alias").symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                subject.future_paths(str(root/"alias"), "new")
            (root/"dangling").symlink_to(root/"absent")
            with self.assertRaises(ValueError):
                subject.future_paths(str(root), "dangling")

    def test_commands_pin_original_semantics_and_new_prefix(self):
        profile = dict(paths=dict(model="/tmp/host/model", fixed_time="/tmp/host/time.so"),
                       prefix=["/tmp/lib/loader", "--library-path", "/tmp/lib", "/tmp/host/model"])
        bindings = {name:dict(actual=dict(path="/tmp/input/"+name)) for name in ("snapshot", "boot1")}
        ui = dict(seconds=5, frames=[2,4]); compiled = subject.compile_ui(ui)
        future = dict(root="/tmp/future", run="/tmp/future/segment", child="/tmp/future/media.child.raw")
        command = subject.commands(profile, bindings, ui, compiled, future)
        argv = command["model_argv"]
        self.assertEqual(argv[argv.index("--snapshot-in")+1], "/tmp/input/snapshot")
        self.assertEqual(argv[argv.index("--max-wall-seconds")+1], "330")
        self.assertEqual(argv[argv.index("--max-instructions")+1], "12000000000")
        self.assertEqual(command["launch_argv"], profile["prefix"][:-1]+argv)
        self.assertEqual(command["environment"]["PN_AUDIT_SNAPSHOT_FLASH"], future["child"])
        self.assertEqual(command["environment"]["PN_AUDIT_SNAPSHOT_BOOT1"], "/tmp/input/boot1")
        self.assertEqual(set(command["environment"]), {"PATH","LANG","LC_ALL","TZ",
            "PN_HISTORY_SPARSE_FLAGS","PN_NAND_READONLY","PN_AUDIT_SNAPSHOT_FLASH",
            "PN_AUDIT_SNAPSHOT_BOOT1","PN_NAND_AUDIT","PN_NAND_AUDIT_MAX_SITES",
            "PN_NAND_DELTA","LD_PRELOAD"})
        self.assertFalse(command["execution_allowed"])
        self.assertEqual(command["expected_USB_actions"], 0)
        self.assertFalse(any(x in argv for x in ("--send-file", "--get-file", "--entry", "--raw")))

    def test_old_gates_and_shorter_bridge_budget_remain_distinct(self):
        b = subject.BUDGETS
        self.assertEqual([b[k]//subject.MIB for k in
            ("copy_free_bytes_exclusive","execute_free_bytes_exclusive","running_free_bytes_minimum")],
            [1400,1200,1050])
        self.assertEqual((b["model_max_wall_seconds"],b["historical_outer_wall_seconds"]), (330,360))
        self.assertEqual((b["new_host_child_stop_deadline_seconds"],b["new_host_supervision_deadline_seconds"],
                          b["bridge_call_limit_seconds"]), (250,270,300))

    def test_old_schema_and_partial_specs_refused_before_output(self):
        for spec in ({}, {"schema":"si34-live-launcher-execution-plan/2"},
                     {"schema":subject.SPEC_SCHEMA,"parent":{}}):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                subject.prepare(spec)

    def test_snapshot_serialized_and_actual_paths_are_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"tiny.snp"
            b = struct.pack("<II",0xcafebee0,0x504e0106)
            b += b"/old/boot1".ljust(512,b"\0") + b"/old/nand".ljust(512,b"\0") + bytes(32)
            p.write_bytes(gzip.compress(b))
            bindings = dict(snapshot=dict(original=dict(path="/old/snapshot"),actual=dict(path=str(p))),
                boot1=dict(original=dict(path="/old/boot1"),actual=dict(path="/new/boot1")),
                NAND=dict(original=dict(path="/old/nand"),actual=dict(path="/new/materialized")))
            original = p.read_bytes()
            result = subject.snapshot_paths(bindings)
            self.assertEqual(result["serialized_paths"], dict(boot1="/old/boot1",NAND="/old/nand"))
            self.assertEqual(result["materialized_parent_NAND"]["path"], "/new/materialized")
            self.assertEqual(p.read_bytes(), original)
            bindings["NAND"]["original"]["path"]="/other/old/nand"
            with self.assertRaises(ValueError):
                subject.snapshot_paths(bindings)

    def test_oversized_host_override_path_rejected(self):
        profile=dict(paths=dict(model="/model",fixed_time="/fixed"),prefix=["/loader","--library-path","/lib","/model"])
        bindings={k:dict(actual=dict(path="/snapshot")) for k in ("snapshot","boot1")}
        future=dict(run="/tmp/new/segment",child="/"+"x"*511)
        with self.assertRaisesRegex(ValueError,"512 bytes"):
            subject.commands(profile,bindings,dict(seconds=5),dict(keys=[],touch=[],frames_us=[]),future)

    def test_changed_profile_content_rejected_by_role_binding(self):
        class Resolver:
            def read_json(self, pin):
                return dict(inputs={k:dict(path="/old/"+k,bytes=1,sha256="a"*64)
                                    for k in ("model","boot1","fixed_time")})
            def verify(self, pin, limit):
                return dict(actual=dict(pin,stat={"st_mode":0o100444}))
        parent = dict(plan={},invocation={},paired_state={"snapshot":{},"NAND":{}})
        profile = dict(snapshot=dict(files={"model":dict(bytes=1,sha256="b"*64)}))
        with self.assertRaisesRegex(ValueError, "old host role differs"):
            subject.input_bindings(Resolver(), parent, profile)

    def test_runtime_derivation_must_be_frozen_by_caller(self):
        derivation=dict(path=str(subject.DERIVATION),bytes=10,sha256="a"*64)
        py=dict(path=str(subject.ROOT/"tools/host_runtime_revision_admission.py"),bytes=20,sha256="b"*64)
        rows=[derivation,py]; sources={x["path"]:dict(x) for x in rows}
        subject.implementation_bound(dict(implementation_sources=rows),sources)
        changed=copy.deepcopy(rows);changed[0]["sha256"]="c"*64
        for bad in (changed,[py],[derivation,derivation,py],rows+[dict(path="/tmp/unknown.py",bytes=0,sha256="d"*64)]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                subject.implementation_bound(dict(implementation_sources=bad),sources)

    def test_foreign_preloaded_parent_is_rejected(self):
        foreign=SimpleNamespace(__file__='/tmp/unrelated/host_installed_parent_admission.py')
        with patch.object(sys, 'modules', {'host_installed_parent_admission':foreign}), \
                self.assertRaisesRegex(ValueError, 'project import: host_installed_parent_admission'):
            subject.source_finish({}, {}, {})

    def test_foreign_preloaded_dependency_is_rejected(self):
        foreign=SimpleNamespace(__file__='/tmp/unrelated/host_installation_storage.py')
        with patch.object(sys, 'modules', {'host_installation_storage':foreign}), \
                self.assertRaisesRegex(ValueError, 'project import: host_installation_storage'):
            subject.source_finish({}, {}, {})


if __name__ == "__main__":
    unittest.main()

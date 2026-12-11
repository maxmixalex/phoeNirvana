"""Explicit source/admission seam for the independently admitted actual candidate.

No frozen module is modified or monkeypatched. The existing two ordinary schemas
remain separate; this lane imports only their pinned leaf verifiers.
"""
import importlib.util
from pathlib import Path
import subprocess
import sys

LANE_ROOT = Path(__file__).resolve().parents[1]
WORK = LANE_ROOT.parent
FROZEN = WORK/'phoe-oom-ordinary-cp15'
SUCCESSOR = WORK/'phoe-oom-postbuild-verify'
READER = SUCCESSOR/'tools/admit_si34_diagnostic_provenance_r2.py'
READER_SHA = '152b53c8ea0c5a1f4a757c1bd07243dae5ae39047f5e0a7c93a453496481b0bb'
REVISION = WORK/'recovery/diagnostic-postbuild-successor-r2/REVISION.json'
REVISION_SHA = '3ddf5506873898802371a37c5773f81d4dfc626b579393f20b3d66348cc23720'
MONITOR = REVISION.parent/'MONITOR.json'
MONITOR_SHA = '78ed235b83e45fca9efb977b5ac1bd6e5f3c633adfc3fbadf057ee5f7d8e4dc8'
REQUEST = WORK/'recovery/oom-cp15-warning-r1/BUILD-REQUEST.json'
REQUEST_SHA = 'bd8a023403313b494a562a7f28c82c1950caf384fd96ea350ad118901e87aaac'
LANE_ROLES = (
    'tools/si34_diagnostic_provenance_lane_sources.py',
    'tools/si34_diagnostic_ordinary_provenance_r2.py',
    'tools/plan_si34_diagnostic_ordinary_provenance_r2.py',
    'tools/execute_si34_diagnostic_ordinary_provenance_r2.py',
    'tools/report_si34_diagnostic_oom_provenance_r2.py',
)
SUCCESSOR_ROLES = (
    'tools/admit_si34_diagnostic_provenance_r2.py',
    'tests/test_si34_diagnostic_provenance_r2.py',
    'docs/SI34-DIAGNOSTIC-PROVENANCE-R2.zh-CN.md',
)


def require(value, message):
    if not value:
        raise ValueError(message)


def load_successor():
    import hashlib
    require(READER.resolve(strict=True) == READER and not READER.is_symlink(), 'fixed frozen successor path required')
    before = READER.read_bytes()
    require(hashlib.sha256(before).hexdigest() == READER_SHA, 'frozen successor reader changed')
    name = 'admit_si34_diagnostic_provenance_r2'
    existing = sys.modules.get(name)
    require(existing is None or Path(existing.__file__).resolve() == READER,
            'different already loaded successor reader')
    if existing is None:
        spec = importlib.util.spec_from_file_location(name, READER)
        existing = importlib.util.module_from_spec(spec)
        sys.modules[name] = existing
        spec.loader.exec_module(existing)
    require(READER.read_bytes() == before, 'successor reader changed during import')
    existing.frozen_helpers()  # Pins original three helpers, fixes their own import root.
    return existing


admission = load_successor()
from si34_diagnostic_after_log import checked, check, exact, pin, read
import plan_si34_diagnostic_after_log as build_plan


def clean_tree(root, expected=None):
    commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
    check(expected is None or commit == expected, 'frozen source commit changed')
    check(not subprocess.check_output(['git', '-C', str(root), 'status', '--porcelain'], text=True),
          'source must be committed and clean')
    return dict(root=str(root), commit=commit, tracked_clean=True,
                git_tree=subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD^{tree}'], text=True).strip())


def source_tree():
    """Five new tools, exact 0dad reader tree and original full 2cd source set."""
    local = clean_tree(LANE_ROOT)
    successor = clean_tree(SUCCESSOR, '0dad57abf9e2036edbb0c4dfd1c21ec3036a27ce')
    frozen = build_plan.source_tree()
    request_pin = pin(REQUEST)
    check(request_pin['sha256'] == REQUEST_SHA and frozen['root'] == str(FROZEN) and
          frozen['commit'] == '2cd100859b09503456d28c883ade1bd7952a3c86' and
          exact(read(REQUEST)['source'], frozen), 'complete original request/source identity differs')
    check(pin(READER)['sha256'] == READER_SHA, 'frozen reader differs')
    paths = [LANE_ROOT/role for role in LANE_ROLES] + [SUCCESSOR/role for role in SUCCESSOR_ROLES]
    check(all(path.resolve(strict=True) == path and not path.is_symlink() for path in paths),
          'exact canonical new/frozen source roles required')
    tracked = subprocess.check_output(['git', '-C', str(LANE_ROOT), 'ls-files', '-z', '--', *LANE_ROLES])
    check(sorted(tracked.decode().rstrip('\0').split('\0')) == sorted(LANE_ROLES), 'all new tools must be tracked')
    files = [*frozen['files'], *[pin(path) for path in paths]]
    check(len({row['path'] for row in files}) == len(files), 'unique complete source roles required')
    return dict(schema='si34-diagnostic-provenance-ordinary-sources/1', **local, files=files,
                frozen_original_request=request_pin,
                frozen_original_source={key:value for key,value in frozen.items() if key != 'files'},
                frozen_successor=successor, successor_reader=pin(READER),
                postbuild_admission=postbuild_receipts())


def final_inputs(refs, source):
    for ref in refs:
        checked(ref)
    check(exact(source_tree(), source), 'new/frozen lane source changed before publication')


def revision_identity(path):
    """Select the actual independently admitted receipt before full verify()."""
    check(Path(path).resolve(strict=True) == REVISION, 'only exact actual successor revision role')
    before = pin(path); monitor_pin = pin(MONITOR)
    check(before['sha256'] == REVISION_SHA and monitor_pin['sha256'] == MONITOR_SHA,
          'actual successful successor admission changed')
    monitor = read(MONITOR)
    check(monitor['passed'] is True and monitor['returncode'] == 0 and monitor['cleanup_completed'] is True and
          monitor['candidate_and_production_bytes_unchanged'] is True and monitor['revision'] == before,
          'complete successful readonly admission receipt required')
    check(pin(path) == before and pin(MONITOR) == monitor_pin,
          'actual admission receipts changed during identity check')
    return before


def postbuild_receipts():
    """Both exact receipts are part of every final source/identity recheck."""
    revision = revision_identity(REVISION)
    monitor = pin(MONITOR)
    check(monitor['sha256'] == MONITOR_SHA and pin(REVISION) == revision,
          'actual postbuild receipts changed before source publication')
    return dict(revision=revision, monitor=monitor)

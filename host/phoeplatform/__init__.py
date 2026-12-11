"""Exact platform/firmware selection for offline builders, not a launcher permit."""
from pathlib import Path
import copy
import hashlib
import json

CATALOG_PATH = Path(__file__).with_name('catalog.json')


class PlatformError(ValueError):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(code + ': ' + detail)


def file_pin(path):
    path = Path(path).resolve(strict=True)
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': h.hexdigest()}


def catalog():
    data = json.loads(CATALOG_PATH.read_text())
    if data.get('schema') != 'phoe-platform-catalog/1':
        raise PlatformError('CATALOG_SCHEMA', 'unsupported catalog')
    tuples = [data['qualified_offline_tuple'], *data.get('additional_offline_tuples', [])]
    identifiers = [item['id'] for item in tuples]
    requests = [json.dumps(item['request'], sort_keys=True) for item in tuples]
    if len(set(identifiers)) != len(identifiers) or len(set(requests)) != len(requests):
        raise PlatformError('CATALOG_AMBIGUOUS', 'duplicate tuple identity or request')
    return data


def _tuples(data):
    return [data['qualified_offline_tuple'], *data.get('additional_offline_tuples', [])]


def example_request(tuple_id=None):
    """Return the exact known tuple. This is not a build or execution permit."""
    data = catalog()
    if tuple_id is None:
        return copy.deepcopy(data['qualified_offline_tuple']['request'])
    for item in _tuples(data):
        if item['id'] == tuple_id:
            return copy.deepcopy(item['request'])
    raise PlatformError('UNKNOWN_TUPLE', 'unregistered tuple: ' + str(tuple_id))


def _differences(actual, expected, prefix='request'):
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [prefix + ': expected an object']
        differences = []
        for key in expected:
            if key not in actual:
                differences.append(prefix + '.' + key + ': missing')
            else:
                differences += _differences(actual[key], expected[key], prefix + '.' + key)
        differences += [prefix + '.' + str(key) + ': unknown field' for key in actual.keys()-expected.keys()]
        return differences
    if type(actual) is not type(expected) or actual != expected:
        return [prefix + ': unsupported value']
    return []


def diagnose(request):
    """Describe recognized facts without authorizing a build or a launch.

    Unknown values remain useful diagnostic input, but never acquire capability
    flags from a nearby product, version label, capacity, or guessed layout.
    """
    data = catalog()
    target = request.get('platform') if isinstance(request, dict) else None
    descriptor = next((x for x in data['targets'] if x['id'] == target), None)
    candidates = _tuples(data)
    known = next((x for x in candidates if not _differences(request, x['request'])), None)
    # An unknown request gets useful differences, never an approximate match.
    if known is None:
        layout_id = request.get('layout_id') if isinstance(request, dict) else None
        known = next((x for x in candidates if x['request']['layout_id'] == layout_id), candidates[0])
    errors = _differences(request, known['request'])
    return {'schema': 'phoe-platform-diagnostic/1', 'mode': 'offline_diagnostic',
        'requested': copy.deepcopy(request), 'known_target': descriptor is not None,
        'target_descriptor': copy.deepcopy(descriptor), 'configuration_recognized': not errors,
        'diagnostics': errors, 'qualified_tuple_id': known['id'] if not errors else None,
        'historically_observed_capabilities': copy.deepcopy(known['capabilities']) if not errors else {},
        'offline_model_build_allowed': False, 'model_execution_authorized': False,
        'physical_launch_allowed': False, 'diagnostic_is_launch_permission': False,
        'actual_input_bytes_verified': False, 'catalog': file_pin(CATALOG_PATH)}


def require_offline_build(request, input_paths):
    """Validate the exact identity/layout tuple and hash actual firmware bytes.

    Callers must use the returned layout instead of carrying forward addresses
    from another target. Success permits this offline build configuration only;
    it says nothing about an eventual physical launch or full functionality.
    """
    report = diagnose(request)
    if not report['configuration_recognized']:
        raise PlatformError('UNSUPPORTED_CONFIGURATION', '; '.join(report['diagnostics']))
    data = next(x for x in _tuples(catalog()) if x['id'] == report['qualified_tuple_id'])
    evidence = []
    root = CATALOG_PATH.resolve().parents[2]
    for expected_evidence in data['evidence']:
        path = root / expected_evidence['path']
        try:
            actual_evidence = file_pin(path)
        except (OSError, ValueError, TypeError) as error:
            raise PlatformError('EVIDENCE_UNREADABLE', str(error)) from error
        if any(actual_evidence[key] != expected_evidence[key] for key in ('bytes', 'sha256')):
            raise PlatformError('EVIDENCE_MISMATCH', expected_evidence['path'])
        evidence.append(actual_evidence)
    expected = data['input_files']
    if not isinstance(input_paths, dict) or set(input_paths) != set(expected):
        raise PlatformError('INPUT_SET', 'provide exactly ' + ', '.join(sorted(expected)))
    pins = {}
    for role, spec in expected.items():
        try:
            pins[role] = file_pin(input_paths[role])
        except (OSError, ValueError, TypeError) as error:
            raise PlatformError('INPUT_UNREADABLE', role + ': ' + str(error)) from error
        if any(pins[role][key] != spec[key] for key in ('bytes', 'sha256')):
            raise PlatformError('INPUT_MISMATCH', role + ': exact input bytes differ')
    report.update(mode='offline_model_build', offline_model_build_allowed=True,
        actual_input_bytes_verified=True, input_files=pins, layout=copy.deepcopy(data['layout']),
        evidence_files=evidence, evidence_bytes_verified=True,
        storage_backend=data.get('storage_backend', 'logical-sector'))
    return report


def require_physical_launch(request, input_paths=None):
    """No platform in this catalog is qualified for physical execution."""
    raise PlatformError('PHYSICAL_NOT_QUALIFIED', 'no physical-launch capability is registered')


__all__ = ['PlatformError', 'catalog', 'diagnose', 'example_request',
           'require_offline_build', 'require_physical_launch']

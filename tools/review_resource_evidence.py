#!/usr/bin/env python3
"""Independent read-only check of recorded ARM REL resource I/O and its endpoint."""
import argparse
import collections
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import zipfile


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def rows(path):
    with gzip.open(path, 'rt') as f:
        return [json.loads(line) for line in f]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--evidence', type=Path, required=True)
    ap.add_argument('--elf', type=Path, required=True)
    ap.add_argument('--sqlite', type=Path, required=True)
    ap.add_argument('--report', type=Path, required=True)
    args = ap.parse_args()
    source = args.evidence / 'RESULT.json'
    d = json.loads(source.read_text())
    assert d['pass'] and not d['invalid'] and d['error'] is None
    assert d['adapter_sha256'] == sha(args.elf)
    trace = rows(args.evidence / 'resource-trace.jsonl.gz')
    calls = rows(args.evidence / 'resource-calls.jsonl.gz')
    chunks = rows(args.evidence / 'file-chunks.jsonl.gz')
    assert len(trace) == d['trace_count'] and len(calls) == d['calls_count']
    counts = collections.Counter(hex(x['op']) for x in trace)
    assert counts == d['transport']
    assert all(x['completed'] and x['ABI_preserved'] and x['mode'] == 16
               and x['error'] is None for x in calls)
    assert counts['0x2'] + counts['0x3'] == d['cow_generation']
    result = d['resource_result']
    assert result['verified'] and result['sqlite_reopened']
    assert result['generation_at_backing_reopen'] == result['generation_before_read'] == result['generation_after_read']
    verified = []
    for entry in result['files']:
        readback = Path(entry['readback_file'])
        assert readback.stat().st_size == entry['bytes'] == entry['read_bytes']
        assert sha(readback) == entry['write_sha256'] == entry['readback_sha256']
        assert entry['EOF_return'] == 0
        groups = [[{k: v for k, v in x.items() if k not in ('file', 'phase')}
                   for x in chunks if x['file'] == entry['target'] and x['phase'] == phase]
                  for phase in ('write', 'read')]
        assert groups[0] == groups[1]
        offset = 0
        with readback.open('rb') as f:
            for chunk in groups[0]:
                assert chunk['offset'] == offset and 0 < chunk['bytes'] <= 8192
                data = f.read(chunk['bytes'])
                assert len(data) == chunk['bytes'] and hashlib.sha256(data).hexdigest() == chunk['sha256']
                offset += len(data)
            assert offset == entry['bytes'] and f.read(1) == b''
        with zipfile.ZipFile(readback) as z:
            assert z.testzip() is None
            assert [(x.filename, x.file_size, x.CRC) for x in z.infolist()] == [
                (x['name'], x['bytes'], int(x['CRC32'], 16)) for x in entry['zip_directory']]
        verified.append({'target': entry['target'], 'bytes': offset,
                         'sha256': sha(readback), 'chunks': len(groups[0]),
                         'ZIP_members': len(entry['zip_directory'])})
    db_before = sha(args.sqlite)
    connection = sqlite3.connect(args.sqlite.resolve().as_uri() + '?mode=ro', uri=True)
    pages = dict(connection.execute('SELECT page,data FROM pages ORDER BY page'))
    connection.close()
    assert len(pages) == d['cow_pages']
    stream = hashlib.sha256()
    for page in range(65536):
        data = pages.get(page, b'\xff' * 2112)
        assert len(data) == 2112
        stream.update(data)
    assert sha(args.sqlite) == db_before
    report = {'pass': True, 'scope': 'Independent artifact and read-only COW inspection; not a new ARM run',
              'result_sha256': sha(source), 'elf_sha256': sha(args.elf),
              'calls': len(calls), 'transport': dict(counts), 'files': verified,
              'virtual_pages_compared': 65536, 'live_pages': len(pages),
              'virtual_raw_sha256': stream.hexdigest(), 'sqlite_sha256': db_before,
              'readback_did_not_change_generation': True, 'UI_tested': False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()

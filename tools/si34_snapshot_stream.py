"""Opt-in host-only snapshot packing: one sealed memfd base, streamed target.

The preserved package schema and old disk-based restore path are unchanged.
No guest state is interpreted; compression must reproduce every original byte.
"""
import base64
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import zlib

from si34_file_delta import pin, require, sync_directory

LIMIT = 256 * 1024 * 1024
CHUNK = 65536
# Linux UAPI values from linux/fcntl.h and asm-generic/fcntl.h. Some Python
# builds expose fcntl() but omit these names; kernel success is still required.
F_ADD_SEALS = getattr(fcntl, 'F_ADD_SEALS', 1033)
F_GET_SEALS = getattr(fcntl, 'F_GET_SEALS', 1034)
BASE_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008


def source_state(path):
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'source symlink')
    s = path.stat()
    require(stat.S_ISREG(s.st_mode), 'source must be a regular file')
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, stat.S_IMODE(s.st_mode))


def inflated(path):
    size = 0
    with gzip.open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(CHUNK), b''):
            size += len(block)
            require(size <= LIMIT, 'snapshot exceeds explicit size bound')
            yield block


def stop_process(proc, details=None):
    # The cleanup policy is unchanged; optional evidence records what it did.
    if details is None:
        details = {}
    details.update(pid=None if proc is None else proc.pid,
                   returncode_before_cleanup=None, requested_signals=[],
                   signal_api_returned=[], signal_delivery_proven=False, process_lookup_misses=[], returncode_after_cleanup=None,
                   reaped=False)
    try:
        if proc is not None:
            details['returncode_before_cleanup'] = proc.poll()
            if details['returncode_before_cleanup'] is None:
                details['requested_signals'].append('SIGTERM')
                try:
                    proc.terminate()
                    details['signal_api_returned'].append('SIGTERM')
                except ProcessLookupError:
                    details['process_lookup_misses'].append('SIGTERM')
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    details['requested_signals'].append('SIGKILL')
                    try:
                        proc.kill()
                        details['signal_api_returned'].append('SIGKILL')
                    except ProcessLookupError:
                        details['process_lookup_misses'].append('SIGKILL')
                    proc.wait()
    finally:
        if proc is not None:
            details['returncode_after_cleanup'] = proc.returncode
            details['reaped'] = proc.returncode is not None


def preserve_encode_broken_pipe(output, errors, error, cleanup):
    """Save bounded diagnostics before the TemporaryFile closes; never overwrite."""
    maximum = 65536
    errors.seek(0, os.SEEK_END)
    total = errors.tell()
    errors.seek(0)
    prefix = errors.read(maximum)
    record = dict(schema='si34-snapshot-encode-broken-pipe/1',
        exception=dict(type=type(error).__name__, errno=error.errno,
                       message=str(error)[:1024]),
        child_cleanup=cleanup,
        stderr=dict(total_bytes_at_capture=total, captured_bytes=len(prefix),
                    maximum_captured_bytes=maximum, truncated=total > len(prefix),
                    prefix_base64=base64.b64encode(prefix).decode('ascii'),
                    prefix_sha256=hashlib.sha256(prefix).hexdigest(),
                    child_reaped_at_capture=cleanup.get('reaped', False),
                    complete_sha256=hashlib.sha256(prefix).hexdigest() if
                    total == len(prefix) and cleanup.get('reaped', False) else None),
        original_exception_preserved=True, package_success_claimed=False,
        exit_cause_inferred=False)
    data = (json.dumps(record, indent=2) + '\n').encode()
    require(len(data) <= 128 * 1024, 'bounded encoder failure record')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix='.encoder-failure-', dir=output,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # A complete new file becomes visible at once; an existing report wins.
        os.link(temporary, output / 'ENCODER-BROKEN-PIPE.json')
        sync_directory(output)
    finally:
        if temporary is not None:
            temporary.unlink()


def sampled_RSS(proc):
    try:
        rows = Path('/proc', str(proc.pid), 'status').read_text().splitlines()
        return next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0)
    except FileNotFoundError:
        return 0


def compare_gzip(blocks, target):
    """Compare the whole inflated stream and all newly recompressed bytes."""
    raw_hash, compressed_hash = hashlib.sha256(), hashlib.sha256()
    raw_bytes = compressed_bytes = 0
    compressor = zlib.compressobj(6, zlib.DEFLATED, 31)
    with target.open('rb') as actual:
        def compare(data):
            nonlocal compressed_bytes
            require(actual.read(len(data)) == data, 'gzip bytes cannot be reproduced exactly')
            compressed_hash.update(data)
            compressed_bytes += len(data)
        for block in blocks:
            raw_bytes += len(block)
            require(raw_bytes <= LIMIT, 'snapshot exceeds explicit size bound')
            raw_hash.update(block)
            compare(compressor.compress(block))
        compare(compressor.flush())
        require(not actual.read(1), 'original gzip has extra bytes')
    return (dict(bytes=raw_bytes, sha256=raw_hash.hexdigest()),
            dict(bytes=compressed_bytes, sha256=compressed_hash.hexdigest()))


def encode(executable, fd, target, raw_target, delta, output):
    proc = None
    peak = 0
    command = [str(executable), '-q', '--patch-from=/proc/self/fd/' + str(fd),
               '-M1024MB', '-3', '--long=28', '-T1', '--stream-size=' + str(raw_target['bytes']), '-c']
    with delta.open('xb') as encoded, tempfile.TemporaryFile(dir=output) as errors:
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=encoded,
                                    stderr=errors, pass_fds=(fd,))
            digest = hashlib.sha256()
            size = 0
            for block in inflated(target):
                proc.stdin.write(block)
                digest.update(block)
                size += len(block)
                peak = max(peak, sampled_RSS(proc))
            proc.stdin.close()
            rc = proc.wait()
            errors.seek(0, os.SEEK_END)
            error_bytes = errors.tell()
            require(error_bytes <= 1 << 20, 'oversize encoder diagnostics')
            errors.seek(0)
            require(rc == 0, 'zstd encode failed: ' + errors.read().decode(errors='replace'))
            require(dict(bytes=size, sha256=digest.hexdigest()) == raw_target,
                    'inflated target changed during encoding')
            encoded.flush()
            os.fsync(encoded.fileno())
            require((os.fstat(encoded.fileno()).st_dev, os.fstat(encoded.fileno()).st_ino) ==
                    (delta.stat().st_dev, delta.stat().st_ino), 'encoded output name replaced')
            return dict(sampled_peak_RSS_KiB=peak, temporary_diagnostic_disk_bytes=error_bytes)
        finally:
            primary = sys.exc_info()[1]
            cleanup = {}
            try:
                stop_process(proc, cleanup)
            except BaseException as cleanup_error:
                if primary is None:
                    raise
                cleanup['cleanup_error'] = (type(cleanup_error).__name__ + ': ' + str(cleanup_error))[:1024]
                primary.add_note('encoder cleanup failed: ' + cleanup['cleanup_error'])
            finally:
                try:
                    if proc is not None and proc.stdin is not None:
                        proc.stdin.close()
                except BaseException as close_error:
                    if primary is None:
                        raise
                    cleanup['stdin_close_error'] = (type(close_error).__name__ + ': ' + str(close_error))[:1024]
                    primary.add_note('encoder stdin close failed: ' + cleanup['stdin_close_error'])
                finally:
                    if isinstance(primary, BrokenPipeError):
                        try:
                            preserve_encode_broken_pipe(output, errors, primary, cleanup)
                        except BaseException as diagnostic_error:
                            primary.add_note('encoder diagnostic preservation failed: ' +
                                (type(diagnostic_error).__name__ + ': ' + str(diagnostic_error))[:1024])


def decode_compare(executable, fd, delta, target, output):
    proc = None
    peak = 0
    with tempfile.TemporaryFile(dir=output) as errors:
        try:
            proc = subprocess.Popen([str(executable), '-q', '-d',
                '--patch-from=/proc/self/fd/' + str(fd), '-M1024MB', str(delta), '-c'],
                stdout=subprocess.PIPE, stderr=errors, pass_fds=(fd,))
            def blocks():
                nonlocal peak
                for block in iter(lambda: proc.stdout.read(CHUNK), b''):
                    peak = max(peak, sampled_RSS(proc))
                    yield block
            raw, compressed = compare_gzip(blocks(), target)
            rc = proc.wait()
            errors.seek(0, os.SEEK_END)
            error_bytes = errors.tell()
            require(error_bytes <= 1 << 20, 'oversize decoder diagnostics')
            errors.seek(0)
            require(rc == 0, 'zstd decode failed: ' + errors.read().decode(errors='replace'))
            return raw, compressed, dict(sampled_peak_RSS_KiB=peak,
                                        temporary_diagnostic_disk_bytes=error_bytes)
        finally:
            stop_process(proc)
            if proc is not None and proc.stdout is not None:
                proc.stdout.close()


def pack(base, target, output):
    require(sys.platform == 'linux' and hasattr(os, 'memfd_create'),
            'streaming-memfd requires Linux memfd sealing; no automatic fallback')
    base, target = Path(base).absolute(), Path(target).absolute()
    old_state, new_state = source_state(base), source_state(target)
    before, final = pin(base), pin(target)
    executable = Path(shutil.which('zstd') or '')
    require(executable.is_file(), 'zstd CLI is required')
    executable_pin = pin(executable)
    version = subprocess.run([str(executable), '--version'], capture_output=True, text=True,
                             check=True, timeout=10).stdout.strip()
    output = Path(output).absolute()
    require(not any(p.is_symlink() for p in (output, *output.parents)), 'output symlink')
    output.mkdir(parents=True, exist_ok=False)
    fd = None
    try:
        fd = os.memfd_create('si34-snapshot-base', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        digest = hashlib.sha256()
        size = 0
        for block in inflated(base):
            view = memoryview(block)
            while view:
                written = os.write(fd, view)
                require(written > 0, 'short memfd write')
                view = view[written:]
            digest.update(block)
            size += len(block)
        old_pin = dict(bytes=size, sha256=digest.hexdigest())
        fcntl.fcntl(fd, F_ADD_SEALS, BASE_SEALS)
        require(fcntl.fcntl(fd, F_GET_SEALS) & BASE_SEALS == BASE_SEALS,
                'kernel did not apply required base seals')
        new_pin, again = compare_gzip(inflated(target), target)
        require(again == final, 'original compressed target changed')
        delta = output / 'snapshot.raw.zst'
        encoder = encode(executable, fd, target, new_pin, delta, output)
        delta_pin = pin(delta)
        restored, compressed, decoder = decode_compare(executable, fd, delta, target, output)
        require(restored == new_pin and compressed == final and pin(delta) == delta_pin,
                'independent decoded snapshot differs')
        require(pin(base) == before and pin(target) == final and source_state(base) == old_state and
                source_state(target) == new_state, 'snapshot source changed')
        require(pin(executable) == executable_pin, 'zstd executable changed')
        record = dict(schema='si34-exact-gzip-snapshot-delta/1',
            base=dict(path=str(base), **before), target=dict(path=str(target), mode=new_state[-1], **final),
            inflated_base=old_pin, inflated_target=new_pin,
            delta=dict(name=delta.name, **delta_pin), delta_codec='zstd',
            codec=dict(wrapper='gzip', zlib_level=6, zlib_wbits=31,
                       compile_version=zlib.ZLIB_VERSION, runtime_version=zlib.ZLIB_RUNTIME_VERSION),
            delta_verification=dict(executable=dict(path=str(executable), **executable_pin), version=version),
            independent_raw_and_compressed_restoration=True, compared_all_target_bytes=True,
            guest_state_interpreted=False, guest_executed=False, source_inputs_unchanged=True,
            host_storage_strategy=dict(mode='streaming-memfd', single_sealed_base_memfd_bytes=size,
                base_seals=BASE_SEALS,
                full_snapshot_temporary_disk_bytes=0, persistent_delta_bytes=delta_pin['bytes'],
                encoder=encoder, decoder=decoder, RSS_is_sampled_not_a_hard_peak=True,
                zstd_memory_argument='-M1024MB', host_RAM_gain_claimed=False,
                calculator_RAM_or_NAND_gain_claimed=False))
        with (output / 'SNAPSHOT.json').open('x') as stream:
            json.dump(record, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(output)
        return record
    finally:
        if fd is not None:
            os.close(fd)

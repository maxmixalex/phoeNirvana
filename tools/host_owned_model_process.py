"""Own one foreground model session; retain its leader until all signals end.

The waitid(WNOWAIT) ownership rule is derived from the reviewed restoration
coordinator 4fa9ac2f. No detached job, process adoption or system-wide kill is
performed. The model is a native single-process executable; any still-live
member of its owned session after leader exit is an execution failure.
"""
import os
from pathlib import Path
import signal
import subprocess
import resource
import shutil
import threading
import time

from host_evidence_resolver import require

MIB = 1024 * 1024


class ResourceGuard:
    """Sample all host phases, including validation and postprocessing.

    The signal only interrupts this supervisor. Its ordinary finally blocks
    retain responsibility for the one owned model group. ru_maxrss also rejects
    a supervisor allocation peak that falls between samples.
    """
    def __init__(self, directory):
        self.directory = Path(directory)
        self.group = None
        self.peak = 0
        self.minimum = shutil.disk_usage(self.directory).free
        self.problem = None
        self.done = threading.Event()
        self.thread = None
        self.previous = None
        self.signal_sent = False
        self.signal_lock = threading.Lock()
        self.defer_interrupt = False
        self.pending_interrupt = False

    def sample(self):
        current = own_rss()
        if self.group is not None:
            current += sum(x['rss'] for x in group_members(self.group))
        peak_self = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        self.peak = max(self.peak, current, peak_self)
        self.minimum = min(self.minimum, shutil.disk_usage(self.directory).free)
        require(self.peak <= 768*MIB, 'whole-command supervisor/group RSS exceeds 768MiB')
        require(self.minimum >= 1050*MIB, 'whole-command disk below 1050MiB')

    def interrupt(self, signum, frame):
        if self.defer_interrupt:
            self.pending_interrupt = True
            return
        raise RuntimeError(self.problem or 'whole-command resource monitor interrupted')

    def watch(self):
        while not self.done.wait(.1):
            try:
                self.sample()
            except BaseException as exc:
                self.problem = type(exc).__name__+': '+str(exc)
                with self.signal_lock:
                    if not self.done.is_set():
                        self.signal_sent = True
                        os.kill(os.getpid(), signal.SIGUSR1)
                return

    def __enter__(self):
        require(signal.getsignal(signal.SIGUSR1) == signal.SIG_DFL,
                'inherited resource signal handler forbidden')
        self.previous = signal.getsignal(signal.SIGUSR1)
        signal.signal(signal.SIGUSR1, self.interrupt)
        try:
            self.sample()
            self.thread = threading.Thread(target=self.watch, name='owned-resource-monitor', daemon=False)
            # Only the sampler thread inherits these blocked supervisor signals.
            # Main-thread state is restored before any native Popen, and Python
            # watchdog handlers therefore run on the owning main thread.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1, signal.SIGALRM})
            try:
                self.thread.start()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        except BaseException:
            signal.signal(signal.SIGUSR1, self.previous)
            raise
        return self

    def check(self):
        require(self.problem is None, self.problem or 'resource monitor failed')
        self.sample()

    def record(self):
        self.check()
        return dict(sampled_peak_RSS_bytes=self.peak, minimum_free_bytes=self.minimum,
                    sample_interval_seconds=.1, supervisor_ru_maxrss_checked=True,
                    scope='entire validation, owned model group, and postprocessing',
                    instantaneous_unsampled_child_peak_claimed=False)

    def __exit__(self, exc_type, exc, traceback):
        # Block the one monitor signal while stopping its sender. Otherwise a
        # queued signal could be delivered after restoring the default handler.
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
        with self.signal_lock:
            self.done.set()
        interrupted = None
        try:
            if self.thread is not None:
                until = time.monotonic()+2
                try:
                    self.thread.join(timeout=2)
                except BaseException as error:
                    interrupted = error
                    self.thread.join(timeout=max(.01, until-time.monotonic()))
            require(self.thread is None or not self.thread.is_alive(), 'resource monitor did not exit')
            if self.signal_sent:
                while signal.sigtimedwait({signal.SIGUSR1}, 0) is not None:
                    pass
        finally:
            signal.signal(signal.SIGUSR1, self.previous)
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        if interrupted is not None:
            raise interrupted
        if exc_type is None:
            require(self.problem is None, self.problem or 'resource monitor failed')


def group_members(pgid):
    found = []
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            text = (path/'stat').read_text()
            row = text[text.rfind(')')+2:].split()
            if int(row[2]) == pgid and int(row[3]) == pgid:
                found.append(dict(pid=int(path.name), state=row[0], start=int(row[19]),
                                  rss=max(0, int(row[21]))*os.sysconf('SC_PAGE_SIZE')))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return found


def peek_exit(proc):
    require(proc.returncode is None, 'leader already reaped; signal ownership lost')
    return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


def owned_signal(proc, sig):
    # ECHILD must propagate. No signal is sent once wait ownership is lost.
    peek_exit(proc)
    os.killpg(proc.pid, sig)


def cleanup(proc):
    errors = []
    try:
        try:
            owned_signal(proc, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except BaseException as exc:
            errors.append(type(exc).__name__ + ': ' + str(exc))
        until = time.monotonic()+2
        while time.monotonic() < until:
            if not [x for x in group_members(proc.pid) if x['state'] != 'Z']:
                break
            time.sleep(.05)
    except BaseException as exc:
        errors.append(type(exc).__name__ + ': ' + str(exc))
    finally:
        try:
            try:
                owned_signal(proc, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as exc:
                errors.append(type(exc).__name__ + ': ' + str(exc))
        finally:
            until = time.monotonic()+3
            try:
                proc.wait(timeout=3)  # FIRST reap, after the last group signal.
            except BaseException as exc:
                errors.append(type(exc).__name__ + ': ' + str(exc))
                try:
                    proc.wait(timeout=max(.01, until-time.monotonic()))
                except BaseException as final:
                    errors.append(type(final).__name__ + ': ' + str(final))
    try:
        remains = [x for x in group_members(proc.pid) if x['state'] != 'Z']
    except BaseException as exc:
        remains = ['unreadable']
        errors.append(type(exc).__name__ + ': ' + str(exc))
    return dict(errors=errors, remaining=remains, leader_reaped=proc.returncode is not None,
                ownership='unreaped direct child PID; WNOWAIT until all group signals finish')


def own_rss():
    return int(Path('/proc/self/statm').read_text().split()[1])*os.sysconf('SC_PAGE_SIZE')


class Deadline:
    """A synchronous command only: 250 seconds to stop, 270 overall."""
    def __init__(self):
        self.started = time.monotonic()
        self.stop = self.started+250
        self.end = self.started+270
        self.defer_interrupt = False
        self.pending_interrupt = False

    def alarm(self, signum, frame):
        if self.defer_interrupt:
            self.pending_interrupt = True
            return
        raise TimeoutError('new-host foreground supervision deadline')

    def __enter__(self):
        require(signal.getsignal(signal.SIGALRM) == signal.SIG_DFL and
                signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
                'no inherited alarm handler/timer permitted')
        signal.signal(signal.SIGALRM, self.alarm)
        self.arm(self.stop)
        return self

    def arm(self, when):
        remaining = when-time.monotonic()
        require(remaining > 0, 'new-host deadline already expired')
        signal.setitimer(signal.ITIMER_REAL, remaining)

    def cleanup_window(self):
        # Called in finally before process cleanup; never prolong beyond end.
        self.arm(self.end)

    def check(self, post=False):
        require(time.monotonic() < (self.end if post else self.stop),
                'new-host foreground deadline exceeded')

    def __exit__(self, *unused):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)


def run_owned(command, environment, cwd, log_path, deadline, free_bytes, publish, resources=None):
    """No argv construction here. Caller supplies the fully revalidated argv.

    publish receives a durable process receipt even on failure. Return never
    grants media acceptance. Sampling includes this supervisor's resident RAM.
    """
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            'SIGCHLD auto-reaping/custom handler forbidden')
    deadline.check()
    proc = None
    error = None
    cleaned = None
    peak = 0
    minimum = free_bytes()
    started = time.monotonic()
    observed_rc = None
    try:
        with Path(log_path).open('xb') as log:
            # Defer only our Python watchdog exceptions during the fork ->
            # returned-Popen handoff. Do not change a mask inherited by exec and
            # do not use preexec_fn while the resource sampler is active.
            deadline.defer_interrupt = True
            if resources is not None:
                resources.defer_interrupt = True
            try:
                proc = subprocess.Popen(command, env=environment, cwd=cwd, stdout=log,
                                        stderr=subprocess.STDOUT, start_new_session=True)
                if resources is not None:
                    resources.group = proc.pid
            finally:
                deadline.defer_interrupt = False
                if resources is not None:
                    resources.defer_interrupt = False
            if getattr(deadline, 'pending_interrupt', False):
                raise TimeoutError('supervision deadline during process creation')
            if resources is not None and resources.pending_interrupt:
                raise RuntimeError(resources.problem or 'resource monitor interrupted during process creation')
            publish('PROCESS.json', dict(pid=proc.pid, pgid=proc.pid, argv=command,
                    environment=environment, cwd=cwd, started_monotonic=started,
                    foreground_only=True, session_owned=True))
            while True:
                observed = peek_exit(proc)
                members = group_members(proc.pid)
                peak = max(peak, own_rss()+sum(x['rss'] for x in members))
                minimum = min(minimum, free_bytes())
                require(peak <= 768*MIB, 'supervisor plus owned model group RSS exceeds 768MiB')
                require(minimum >= 1050*MIB, 'remaining disk below 1050MiB')
                require(Path(log_path).stat().st_size <= 16*MIB, 'model log exceeds 16MiB')
                deadline.check()
                if observed is not None:
                    observed_rc = (observed.si_status if observed.si_code == os.CLD_EXITED
                                   else -observed.si_status)
                    require(not [x for x in members if x['pid'] != proc.pid and x['state'] != 'Z'],
                            'live descendant after native model leader exit')
                    break
                time.sleep(.1)
    except BaseException as exc:
        error = exc
    finally:
        try:
            deadline.cleanup_window()
        except BaseException as exc:
            if error is None:
                error = exc
        if proc is not None:
            cleaned = cleanup(proc)
        if resources is not None:
            resources.group = None
        record = dict(returncode=proc.returncode if proc else None, observed_returncode=observed_rc,
            elapsed_seconds=time.monotonic()-started, sampled_peak_RSS_bytes=peak,
            minimum_free_bytes=minimum, cleanup=cleaned,
            forced_stop=None if error is None else type(error).__name__+': '+str(error),
            monitoring_scope='supervisor plus owned native process group; no detached execution')
        publish('PROCESS-RESULT.json', record)
    if error is not None:
        raise error
    require(cleaned and not cleaned['errors'] and not cleaned['remaining'] and
            cleaned['leader_reaped'], 'model cleanup not completely proven')
    require(record['returncode'] == observed_rc == 0, 'model did not exit cleanly')
    require(free_bytes() >= 1050*MIB, 'post-model disk floor')
    deadline.check(post=True)
    return record

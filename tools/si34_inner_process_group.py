"""Bounded host process-group observation and unconditional owned-group cleanup.

Uses the same /proc pgrp accounting as the frozen return-inventory monitor
129ecde. Limits are supplied by this caller; no guest policy is changed.
"""
import os
from pathlib import Path
import signal
import subprocess


def group_rss(pgid):
    total=0
    for p in Path('/proc').glob('[0-9]*'):
        try:
            raw=(p/'stat').read_text();fields=raw[raw.rindex(')')+2:].split()
            if int(fields[2])==pgid:
                total+=next((int(x.split()[1])for x in (p/'status').read_text().splitlines()
                             if x.startswith('VmRSS:')),0)
        except (FileNotFoundError,ProcessLookupError):pass
    return total


def stop_group(proc):
    # Only call for a Popen created here with start_new_session=True. Also
    # terminate surviving children after a normally exited leader.
    errors=[]
    for sig in (signal.SIGTERM,signal.SIGKILL):
        try:os.killpg(proc.pid,sig)
        except ProcessLookupError:pass
        except BaseException as error:errors.append(error)
        try:proc.wait(timeout=3)
        except subprocess.TimeoutExpired as error:
            if sig==signal.SIGKILL:errors.append(error)
        except BaseException as error:errors.append(error)
    if errors:raise RuntimeError('owned process group cleanup failed: '+repr(errors))

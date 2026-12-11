#!/usr/bin/env python3
"""Pin the recovered 119a host loader. This tool never executes model main/ARM.

A profile and dual argv are host facts, not ordinary-run admission. The caller
must independently validate the historical parent, UI, model profile, owned
media, resource gates, audit and final pairing using a new explicit schema.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import sysconfig
import zlib
import gzip
import lzma

SCHEMA = "si34-private-host-runtime-profile/1"
MODEL_SHA = "119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a"
EXPECTED = {
    "model": (3027552, MODEL_SHA),
    "loader": (225672, "b2df024c2ba0a5885e975534a53531a4af5294a1427deb5518ceea2280e8fdd5"),
    "libc": (1995216, "c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde"),
    "libm": (977112, "6d567d53e895273ca14a1f9dc164fc6c8d39aed2f60aa46a733c2784228915f3"),
    "libgcc": (182856, "30c61ab012a4241bed033725a09b61f5fdd3bb7df95ee852d0b096520524c7af"),
    "libstdcxx": (2497768, "972bb2a18b71140dab0240f8a1f68ab3fb1d56bcd4c4f824a91b70888faf5a00"),
    "libz": (125376, "6c13931760210e8b391b63a337dfe4071346c4ad6e3827694edb7b6989bb16dd"),
    "fixed_time": (15016, "4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428"),
}
NAMES = {"loader":"ld-linux-x86-64.so.2", "libc":"libc.so.6",
         "libm":"libm.so.6", "libgcc":"libgcc_s.so.1",
         "libstdcxx":"libstdc++.so.6.0.33", "libz":"libz.so.1.3.1"}
ALIASES = {"libstdc++.so.6":"libstdc++.so.6.0.33", "libz.so.1":"libz.so.1.3.1"}
PYTHON_SHA = "c5d7edc40ae7e9b8142b97856c6ea56f8ab7f97677cf9f90d68dda0dba266f68"
# The same vocabulary as execute_live_run.py 590e2a15, not its full admission.
ARITY = {'--model':1,'--cm-identity-profile':1,'--snapshot-in':1,
 '--max-guest-us':1,'--max-instructions':1,'--max-wall-seconds':1,
 '--no-instruction-tail':0,'--stop-on-bad':0,'--stop-on-fault':0,
 '--trace-limit':1,'--io-trace-limit':1,'--usb-after-us':1,
 '--send-file':2,'--get-file':2,'--usb-list':1,'--stop-after-usb':0,
 '--summary':1,'--trace':1,'--frame':1,'--snapshot-out':1,
 '--frame-dir':1,'--frame-at-us':1,'--key-at-us':4,'--touch-at-us':5,
 '--watch-pc':1,'--watch-pc-limit':1,'--usb-protocol':1,'--stop-pc':1}
REPEAT = {'--send-file','--get-file','--usb-list','--frame-at-us',
          '--key-at-us','--touch-at-us','--watch-pc'}
CLEAN_ENV = {"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stats(s):
    return {k:getattr(s, k) for k in
            ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}


def pin(path):
    p = Path(path)
    require(p.is_absolute() and p.resolve(strict=True) == p, "noncanonical path")
    before = p.lstat()
    require(stat.S_ISREG(before.st_mode), "not a regular file")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(stats(os.fstat(fd)) == stats(before), "file changed before read")
        h = hashlib.sha256()
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            h.update(block)
        require(stats(os.fstat(fd)) == stats(before) == stats(p.lstat()),
                "file changed while reading")
    finally:
        os.close(fd)
    return {"path":str(p),"bytes":before.st_size,"sha256":h.hexdigest(),"stat":stats(before)}


def alias_pin(path, target):
    p = Path(path)
    before = p.lstat()
    require(stat.S_ISLNK(before.st_mode) and os.readlink(p) == target, "alias changed")
    require(Path(target).name == target and p.resolve(strict=True) == p.parent / target,
            "alias escapes private library directory")
    require(stats(before) == stats(p.lstat()), "alias changed during read")
    return {"path":str(p),"target":target,"stat":stats(before)}


def python_identity():
    require(sys.version_info[:3] == (3,13,18), "different Python version")
    require(zlib.ZLIB_VERSION == zlib.ZLIB_RUNTIME_VERSION == "1.3.2", "different zlib")
    executable = pin(Path(sys.executable).resolve(strict=True))
    require(executable["sha256"] == PYTHON_SHA, "different Python executable")
    libpython = Path(sysconfig.get_config_var("LIBDIR")) / sysconfig.get_config_var("LDLIBRARY")
    return {"version":sys.version,"executable":executable,
            "libpython":pin(libpython.resolve(strict=True)),
            "zlib_compile":zlib.ZLIB_VERSION,"zlib_runtime":zlib.ZLIB_RUNTIME_VERSION,
            "modules":{m.__name__:pin(Path(m.__file__).resolve(strict=True)) for m in (zlib,gzip,lzma)},
            "machine":platform.machine()}


def snapshot(paths):
    require(type(paths) is dict and set(paths) == set(EXPECTED), "exact input roles required")
    result = {}
    for role, expected in EXPECTED.items():
        require(type(paths[role]) is str, "path must be a string")
        row = pin(paths[role])
        require((row["bytes"],row["sha256"]) == expected, "wrong input: " + role)
        result[role] = row
    lib = Path(paths["loader"]).parent
    require(lib.is_absolute() and lib.resolve(strict=True) == lib, "private library path")
    require({p.name for p in lib.iterdir()} == set(NAMES.values()) | set(ALIASES),
            "unexpected private library directory entry")
    library_directory = {"path":str(lib),"stat":stats(lib.stat())}
    for role, name in NAMES.items():
        require(Path(paths[role]) == lib/name, "private library layout differs: " + role)
    return {"files":result, "library_directory":library_directory, "aliases":{n:alias_pin(lib/n,t) for n,t in ALIASES.items()},
            "python":python_identity(), "tool":pin(Path(__file__).resolve(strict=True))}


def create_profile(paths):
    current = snapshot(paths)
    return {"schema":SCHEMA, "scope":"host loader only; ordinary execution requires separate admission",
            "model_main_executed":False, "ARM_executed":False,
            "ordinary_execution_admitted":False, "historical_receipts_modified":False,
            "package_authentication":"Official Debian HTTPS and SHA chain; InRelease PGP NOT verified",
            "new_host_dependencies":True, "paths":paths, "snapshot":current,
            "prefix":[paths["loader"],"--library-path",str(Path(paths["loader"]).parent),paths["model"]]}


def validate_profile(profile):
    require(type(profile) is dict and profile.get("schema") == SCHEMA, "profile schema")
    require(set(profile) == {"schema","scope","model_main_executed","ARM_executed",
        "ordinary_execution_admitted","historical_receipts_modified","package_authentication",
        "new_host_dependencies","paths","snapshot","prefix"}, "profile field set")
    expected = create_profile(profile["paths"])
    require(json.dumps(profile,sort_keys=True,separators=(",",":")) ==
            json.dumps(expected,sort_keys=True,separators=(",",":")), "host profile or input drift")
    return profile


def semantic_argv(profile, argv):
    require(type(argv) is list and len(argv) >= 2 and
            all(type(x) is str and "\x00" not in x for x in argv), "argv strings")
    require(argv[0] == profile["paths"]["model"], "wrong model executable")
    if argv[1:] == ["--help"]:
        return
    seen=set();i=1;values={}
    while i < len(argv):
        flag=argv[i]
        require(flag in ARITY and (flag not in seen or flag in REPEAT), "invalid model flag")
        n=ARITY[flag]
        require(i+n < len(argv), "truncated model option")
        values.setdefault(flag,[]).append(argv[i+1:i+1+n])
        seen.add(flag);i+=1+n
    require(values.get("--model")==[["cm-cas"]], "model identity")
    require(values.get("--cm-identity-profile")==[["observed-cm-cas-20261205"]], "CM identity")
    require(values.get("--max-instructions")==[["12000000000"]] and
            values.get("--max-wall-seconds")==[["330"]], "execution maximums")
    guest=values.get("--max-guest-us")
    require(guest and len(guest)==1 and guest[0][0].isdigit() and
            1<=int(guest[0][0])<=90000000, "guest time bound")
    require("--snapshot-in" in values, "snapshot is mandatory")
    require(values.get("--usb-protocol", [["nnse"]]) == [["nnse"]], "USB protocol")
    for name in ("--no-instruction-tail","--stop-on-bad","--stop-on-fault"):
        require(name in values, "required fault bound")
    require(values.get("--trace-limit")==[["0"]] and
            values.get("--io-trace-limit")==[["0"]], "trace limits")
    # This deliberately does not claim parent, USB ordering, UI, media or result admission.


def dual_argv(profile, argv):
    validate_profile(profile)
    semantic_argv(profile, argv)
    return {"model_argv":list(argv), "launch_argv":profile["prefix"][:-1]+list(argv),
            "ordinary_request_validated":False, "execution_allowed":False}


def stop_owned(proc):
    """Do not signal a group after its leader has already been reaped."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    proc.wait(timeout=2)


def check_loader(profile):
    validate_profile(profile)
    before = profile["snapshot"]
    rows=[]
    lib = str(Path(profile["paths"]["loader"]).parent)
    expected_names = {"libz.so.1","libstdc++.so.6","libgcc_s.so.1","libc.so.6",
                      "libm.so.6","/lib64/ld-linux-x86-64.so.2"}
    for option, preload in (("--verify",False),("--list",False),("--list",True)):
        argv=profile["prefix"][:-1]+[option,profile["paths"]["model"]]
        env=dict(CLEAN_ENV)
        if preload:
            env["LD_PRELOAD"]=profile["paths"]["fixed_time"]
        proc=None
        try:
            proc=subprocess.Popen(argv,cwd="/tmp",env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            stdout,stderr=proc.communicate(timeout=20)
        finally:
            if proc is not None:
                stop_owned(proc)
        row={"argv":argv,"environment":env,"cwd":"/tmp","exit_code":proc.returncode,
             "stdout":stdout.decode("utf-8"),"stderr":stderr.decode("utf-8")}
        rows.append(row)
        require(proc.returncode==0 and not stderr, "loader inspection failed")
        if option=="--list":
            providers={}
            direct=[]
            for line in row["stdout"].splitlines():
                line=line.strip()
                if "=>" in line:
                    name, rest=line.split("=>",1)
                    providers[name.strip()]=rest.strip().split(" (",1)[0]
                else:
                    direct.append(line.split(" (",1)[0])
            require(set(providers)==expected_names, "dependency list differs")
            require(providers["/lib64/ld-linux-x86-64.so.2"]==profile["paths"]["loader"],
                    "different interpreter")
            for name,path in providers.items():
                require(path==str(Path(lib)/(Path(name).name)), "dependency outside prefix")
            require(direct==(["linux-vdso.so.1",profile["paths"]["fixed_time"]] if preload
                             else ["linux-vdso.so.1"]), "unexpected direct loader object")
    require(snapshot(profile["paths"])==before, "inputs changed during loader checks")
    return {"schema":"si34-private-loader-check/1","passed":True,"profile":profile,
            "runs":rows,"model_main_executed":False,"ARM_executed":False,
            "ordinary_execution_admitted":False}


def write_new(path, value):
    with Path(path).open("x") as f:
        json.dump(value,f,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest="command",required=True)
    a=s.add_parser("create");a.add_argument("--paths",type=Path,required=True)
    a.add_argument("--output",type=Path,required=True)
    a=s.add_parser("validate");a.add_argument("--profile",type=Path,required=True)
    a=s.add_parser("check-loader");a.add_argument("--profile",type=Path,required=True)
    a.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    if args.command=="create":
        record=create_profile(json.loads(args.paths.read_text()));write_new(args.output,record)
    else:
        record=json.loads(args.profile.read_text())
        if args.command=="validate":
            validate_profile(record)
        else:
            write_new(args.output,check_loader(record))
    print(json.dumps({"host_check_completed":True,"ARM_executed":False,
                      "ordinary_execution_admitted":False}))


if __name__=="__main__":
    main()

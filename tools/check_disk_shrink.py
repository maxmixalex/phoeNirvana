"""Run the delivered ARM file-shrink adapter, with Ndless I/O on a scratch file.

The host model supplies a temporary file, not a mounted calculator filesystem.
Pass the directory from build_unified.sh containing files/ and launcher/.
"""

import argparse
from pathlib import Path
from tempfile import TemporaryFile

import unicorn as uc
from check_host_models import CODE, PATH, Machine
from unicorn import arm_const as arm


def check(build: Path) -> None:
    code = (build / "launcher/launcher.bin").read_bytes()
    assert (build / "files/launcher.tns").read_bytes()[44:] == code
    m = Machine(build / "launcher/launcher.elf", CODE, code)
    original = b"record" + bytes(range(256)) * 700
    path = "/documents/phoe/boot/test/disk.pnvd.tns"
    native = "A:" + path.replace("/", "\\")
    m.cpu.mem_write(PATH, path.encode() + b"\0")
    stream, descriptor = 0x10080000, 7
    opened = 0
    calls: list[int] = []
    with TemporaryFile() as f:

        def service(cpu: uc.Uc, interrupt: int, _user: object) -> None:
            nonlocal opened
            assert interrupt == 2
            swi = m.read(cpu.reg_read(arm.UC_ARM_REG_PC) - 4) & 0xFFFFFF
            a, b, c = (cpu.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(3))
            calls.append(swi)
            result = 0
            if swi == 0:  # fopen
                assert not opened and m.text(a) == path and m.text(b) == "rb"
                f.seek(0)
                result = opened = stream
            elif swi == 33:  # fseek
                assert (a, b, c) == (stream, 0, 2) and opened == stream
                f.seek(b, c)
            elif swi == 89:  # ftell
                assert a == opened == stream
                result = f.tell()
            elif swi == 3:  # fclose
                assert opened == a == stream
                opened = 0
            elif swi == 90:  # NU_Open
                assert not opened and (m.text(a), b, c) == (native, 2, 0)
                if failure == "open":
                    result = -1
                else:
                    result = opened = descriptor
            elif swi == 92:  # NU_Truncate
                assert a == opened == descriptor and b == after
                if failure == "truncate":
                    result = -1
                elif failure != "noop":
                    f.truncate(b)
            elif swi == 91:  # NU_Close
                assert a == opened == descriptor
                opened = 0
                if failure == "close":
                    result = -1
            else:
                raise AssertionError(swi)
            cpu.reg_write(arm.UC_ARM_REG_R0, result & 0xFFFFFFFF)

        m.cpu.hook_add(uc.UC_HOOK_INTR, service)

        def shrink(before: int, wanted: int) -> bool:
            calls.clear()
            result = m.call("pn_shrink_file", PATH, before, wanted)
            assert not opened
            return result == 0

        size = len(original)
        for failure in ("open", "truncate", "noop", "close", ""):
            for after in (size - 1, size - 65536):
                f.seek(0)
                f.write(original)
                for args in ((size + 1, after), (size, 0), (size, size + 1)):
                    assert not shrink(*args) and 90 not in calls
                assert shrink(size, after) == (not failure)
                f.seek(0)
                shortened = failure in ("", "close")
                assert f.read() == (original[:after] if shortened else original)
                if shortened:
                    assert shrink(size, after) and 90 not in calls
    print("ARM file shrink and replay OK (simulated Ndless I/O)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    check(parser.parse_args().build)

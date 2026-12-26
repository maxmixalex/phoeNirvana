"""Compare local sense reports with stock ARM BattMon and panel routines."""

import argparse
import ctypes as ct
import subprocess
import tempfile
from pathlib import Path

from test_stock import FILTER, FLAGS, REGS, SCALE, Stock, array, pack
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

PANEL = 0x11349890
DUTY = 0x900F0020
MODE = 0x11369EFC
POWER_FLAGS = 0x11369FCC


class Handoff(Stock):
    def hook(self, m, pc, size, ctx):
        answer = 0
        if pc == 0x10333220:
            pass  # The test publishes a complete set of samples before each call.
        elif pc == 0x100E75B8:
            answer = self.adc5
        elif pc == 0x102DEE3C:
            answer = self.external
        elif pc == 0x100E7250:
            self.select = m.reg_read(REGS[0])
        elif pc == 0x10958548:
            self.events.append(m.reg_read(REGS[1]))
        else:
            super().hook(m, pc, size, ctx)
            return
        m.reg_write(REGS[0], answer)
        m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))

    def report(self, path):
        lines = path.read_text(encoding="ascii").splitlines()
        assert lines[0] == "phoeNirvana CX sensors 1" and lines[-1] == "End"

        def values(prefix):
            (row,) = [line for line in lines if line.startswith(prefix + " ")]
            return [int(n) for n in row[len(prefix) :].split()]

        write = self.vm.mem_write
        assert values("OS") == [self.word(0x10000020)]
        (features,) = values("Features")
        assert features & 0x85 == 0x85
        write(0x11363AB0, pack(features))
        write(SCALE + 4, pack(*values("ADC nominal reference")))
        for i in range(7):
            gain, a, b = values(f"ADC {i}")
            write(SCALE + 12 + i * 4, pack(gain))
            write(0x11369B54 + i * 8, pack(a, b))
        power = self.calibration()
        for i in range(5):
            f = values(f"Filter {i}")
            power[23 + 5 * i : 28 + 5 * i] = f
            write(FILTER + 24 * i, pack(*f))
        power[51], power[50], power[49], power[48] = values("BattMon ready low count held")
        write(FLAGS, pack(power[49], power[50]))
        write(FLAGS + 0x30, pack(power[48]))
        power[53:56] = values("Charge mode source flags")
        write(MODE, bytes([power[53]]))
        write(POWER_FLAGS, pack(power[55]))
        panel = array(*values("LCD kind duty midpoint step"), 0, 0, 0, 0)
        for i in range(2):
            lo, hi, mid, step = values(f"Profile {i}")
            panel[4 + 2 * i] = lo | hi << 16
            panel[5 + 2 * i] = mid | step << 16
        return power, panel


def check(s, lib, path):
    p, panel = s.report(path)
    status = array(0, 0, 0, 0)
    result = lib.cx_power_status(p, None, status)
    if result == -2:
        print("ADC6 is unavailable in this report. Skipping source comparison.")
    else:
        assert result == 0 and status[0] == s.call(0x100DFB94)
        assert status[3] == s.call(0x100E044C)
        print(
            f"Supply {status[0]}, filtered pack {status[1]} mV, native band {status[2]}, held {status[3]}"
        )

    k, duty, mid, step = panel[:4]
    lo = panel[4 + 2 * k] & 65535
    hi = panel[4 + 2 * k] >> 16
    s.vm.mem_write(
        PANEL + 0x70,
        pack((duty - mid) & 0xFFFFFFFF, hi - mid, (lo - mid) & 0xFFFFFFFF, 1, mid, step),
    )
    s.vm.mem_write(DUTY, pack(duty))
    value = array(0)
    for action in [1] * 10 + [0] * 11 + [2, 3] + [1] * 3:
        addr = [0x10023A00, 0x100239A4, 0x10023A5C, 0x10023964][action]
        s.call(addr, s.word(PANEL + 0x70))
        assert lib.cx_light(panel, action, value) == 0
        assert s.word(DUTY) == value[0]
    print(f"Panel {k} matched, range {lo} to {hi}, step {step}")

    # Exercise the charger checkpoint with modeled ADC inputs. This does
    # not infer an actual voltage or a port type from a missing channel.
    for mode in (p[53], 6):
        p[53] = mode
        s.vm.mem_write(MODE, bytes([mode]))
        s.raw[0] = 926
        adc0 = array(0)
        assert lib.cx_adc_voltage(p, 0, s.raw[0], adc0) == 0
        for s.adc5, adc6, s.external in [(4500, 3000, 0), (4501, 3000, 0), (4501, 3001, 1)]:
            s.aux = [adc6]
            s.select = 0
            s.events = []
            action = array(0, 0)
            s.call(0x100E0B74)
            assert lib.cx_charge_check(p, adc0[0], s.adc5, adc6, s.external, action) == 0
            assert [s.word(FLAGS + 0x30), *s.events, s.select] == [p[48], *action]
    print("Charger checkpoint matched")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    parser.add_argument("reports", type=Path, nargs="+")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "handoff.so"
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fPIC",
                "-shared",
                "-O2",
                "handoff.c",
                "monitor.c",
                "-o",
                str(obj),
            ],
            cwd=Path(__file__).resolve().parent,
            check=True,
        )
        with args.ram.open("rb") as f:
            stock = Handoff(f.read(0x1400000))
        stock.vm.mem_map(DUTY - 32, 4096)
        for report in args.reports:
            check(stock, ct.CDLL(str(obj)), report)

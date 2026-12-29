"""Exercise the CX's live sample interface with controlled ADC responses."""

import argparse
import struct
import tempfile
from bisect import bisect_left
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.adc import CONTROL, PROBE, STATE, adc

PMU = 0x900B0000
ADC = 0xC4000000
STACK = 0x12500000
REQUEST = STACK + 0x100
RETURN = STACK + 0x200


def replay(path: Path) -> tuple[bytes, list[tuple[int, int, int]]]:
    """Synthesize ADC inputs from sense's VSYS and pack readings, where available.

    A held pack value cannot stand in for a fresh conversion. The report
    contains no raw ADC5 or ADC6 observations. Do not infer charge current.
    """
    lines = path.read_text(encoding="ascii").splitlines()
    if not lines or lines[0] != "phoeNirvana CX sensors 1" or lines[-1] != "End":
        raise ValueError("unknown sensor report")

    def values(prefix: str) -> list[int]:
        (line,) = (line for line in lines if line.startswith(prefix + " "))
        return [int(n) for n in line[len(prefix) :].split()]

    (features,) = values("Features")
    nominal, ref = values("ADC nominal reference")
    table = [values(f"ADC {i}") for i in range(7)]
    gains = [row[0] for row in table]
    pairs = [v for row in table for v in row[1:]]
    profile = struct.pack("<24I", features, nominal, ref, *gains, *pairs)
    mode = values("Charge mode source flags")[0]
    if not nominal or not ref or values("BattMon ready low count held")[0] != 1:
        raise ValueError("incomplete sensor calibration")

    # BattMon reports a pair of measurements. Their mean can lie between
    # two adjacent ADC codes. Find the closer input at the reported gain.
    def vector(channel: int, target: int) -> tuple[int, int, int]:
        gain, lo, hi = table[channel]

        def convert(raw: int) -> int:
            scale = nominal if channel == 2 else ref
            delta = ((raw * nominal // scale * gain // 1000 * 3225 + 500) // 1000) - lo
            mv = abs(delta) * 1000 // (hi - lo)
            return 3000 + (-mv if delta < 0 else mv)

        if not gain or hi <= lo or not convert(0) <= target <= convert(65535):
            raise ValueError("sensor reading outside calibrated range")
        upper = bisect_left(range(65536), target, key=convert)
        raw = min((max(0, upper - 1), upper), key=lambda i: abs(convert(i) - target))
        return channel + 1, raw, convert(raw)

    vsys = values("Filter 0")[1]
    if vsys <= 3400:
        raise ValueError("low VSYS requires a fresh ADC3 observation")
    readings = []
    if mode not in range(2, 7):
        readings.append(vector(0, values("Filter 4")[1]))
    readings.append(vector(2, vsys))
    return profile, readings


def test_driver(code: bytes, reports: tuple[Path, ...] = ()) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    for page in (PROBE & ~4095, STACK, PMU, ADC, 0x900A0000):
        cpu.mem_map(page, 4096)
    cpu.mem_write(PROBE, code)

    def store(at: int, *words: int) -> None:
        cpu.mem_write(at, struct.pack(f"<{len(words)}I", *words))

    def read(at: int) -> int:
        return int.from_bytes(cpu.mem_read(at, 4), "little")

    store(PMU + 0x18, 0x123410, 0, 0x405010)
    store(ADC + 8, 0x02345678)
    pending = 0
    samples: list[int] = []
    channels: list[int] = []
    references: list[int] = []

    def on_read(cpu: un.Uc, kind: int, addr: int, size: int, value: int, context: object) -> None:
        if addr == ADC + 4:
            store(addr, pending)

    def on_write(cpu: un.Uc, kind: int, addr: int, size: int, value: int, context: object) -> None:
        nonlocal pending
        if addr == ADC + 4:
            pending &= ~value
        if ADC + 256 <= addr < ADC + 480 and addr % 32 == 0:
            ch = (addr - ADC - 256) // 32
            assert not ((read(PMU + 24) | read(PMU + 32)) & 16)
            assert not read(ADC + 8) & (15 << (4 * ch)) and value == 1
            channels.append(ch)
            references.append(read(STATE + 8))
            if samples:
                store(addr + 16, samples.pop(0))
                pending |= 3 << (4 * ch)

    cpu.hook_add(un.UC_HOOK_MEM_READ, on_read, begin=ADC, end=ADC + 4095)
    cpu.hook_add(un.UC_HOOK_MEM_WRITE, on_write, begin=ADC, end=ADC + 4095)

    def issue(op: int, pin: int = 0) -> tuple[int, int]:
        channels.clear()
        references.clear()
        enable = read(ADC + 8)
        store(REQUEST, op, 0, 0xFFFFFFFF, pin)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_R1, REQUEST)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK + 4080)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        cpu.emu_start(CONTROL, RETURN, count=400000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 0xFF == 0x13
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK + 4080
        assert (read(PMU + 24), read(PMU + 32), read(ADC + 8)) == (
            0x123410,
            0x405010,
            enable,
        )
        return read(REQUEST + 8), read(REQUEST + 12)

    # Board capability and ASIC high byte are independent observations.
    # The first-generation conversion block has low 24 bits 0x101.
    store(0x900A0000, 0x102)
    assert issue(1)[0] == 0xFFFFFFFA and not channels
    for asic in (0x101, 0x10000101):
        store(0x900A0000, asic)
        assert issue(1)[0] == 0
    for pin, ch in ((1, 0), (3, 2), (6, 5), (7, 6)):
        samples[:] = [3, 1025] + [900] * 8
        assert issue(1001, pin) == (0, 900)
        assert channels == [ch] * 10 and not pending and not samples
    # Compute the pack response from the actual captured scale. Decreasing
    # the input must reduce the measured voltage even if a USB rail is high.
    nominal, ref, gain = struct.unpack_from("<3I", code, STATE - PROBE + 4)
    low, high = struct.unpack_from("<2i", code, STATE - PROBE + 40)
    values = []
    for raw in (930, 725):
        samples[:] = [raw] * 10
        status, mv = issue(1002, 1)
        delta = (raw * nominal // ref * gain // 1000 * 3225 + 500) // 1000 - low
        scaled = abs(delta) * 1000 // (high - low)
        assert status == 0 and mv == 3000 + (scaled if delta >= 0 else -scaled)
        values.append(mv)
    assert values[0] > values[1]
    features, policy = struct.unpack_from("<HH", code, STATE - PROBE)
    if policy == 1:
        for pin in (3, 6, 7):
            samples[:] = [440] * 10
            assert issue(1002, pin) == (0, 2838) and read(STATE + 8) == ref == 1
            assert channels == [pin - 1] * 10
    elif policy == 2:
        # 3.9.1/4.0.0 use a percentage, only on reference-equipped hardware.
        uses_reference = bool(features & 0x80)
        for observed in (80, 78):
            samples[:] = [440] * 10 + ([observed] * 10 if uses_reference else [])
            status, mv = issue(1002, 3)
            assert status == 0 and 0 < mv < 3400
            assert channels == [2] * 10 + ([3] * 10 if uses_reference else [])
            assert read(STATE + 8) == (103 if uses_reference and observed > 78 else 100)
            if uses_reference:
                old = read(STATE + 8)
                samples[:] = [440] * 10 + [80] * 4
                assert issue(1002, 3) == (0xFFFFFFFA, 0xFFFFFFFF)
                assert read(STATE + 8) == old
    else:
        assert policy == 0
        # Low supply switches to ADC3. A failed update must not corrupt the
        # previous scale. A subsequent high VSYS returns to the nominal reference.
        samples[:] = [440] * 10 + [nominal + 2] * 10 + [440] * 10
        status, mv = issue(1002, 3)
        assert status == 0 and mv < 3400 and read(STATE + 8) == nominal + 2
        assert channels == [2] * 10 + [3] * 10 + [2] * 10
        samples[:] = [440] * 10 + [0] * 10
        assert issue(1002, 3) == (0xFFFFFFFA, 0xFFFFFFFF) and read(STATE + 8) == nominal + 2
        assert references == [nominal + 2] * 20
        samples[:] = [440] * 10 + [nominal + 3] * 10 + [440] * 2
        assert issue(1002, 3) == (0xFFFFFFFA, 0xFFFFFFFF) and read(STATE + 8) == nominal + 2
        assert references == [nominal + 2] * 23
        samples[:] = [930] * 10
        status, mv = issue(1002, 3)
        assert status == 0 and mv > 3400 and read(STATE + 8) == nominal
    # The stock ADC acknowledges the conversion bit, leaving bit 1 set on
    # each channel. A fresh conversion must still work and retain those flags.
    pending = 0x02222222
    for pin, ch in ((1, 0), (3, 2), (6, 5), (7, 6)):
        samples[:] = [930] * 10
        assert issue(1001, pin) == (0, 930)
        assert pending == 0x02222222 and channels == [ch] * 10
    samples[:] = [725] * 10
    assert issue(1002, 1) == (0, values[1]) and pending == 0x02222222
    pending = 1
    assert issue(1002, 1) == (0xFFFFFFFA, 0xFFFFFFFF) and pending == 1 and not channels
    pending = 0
    assert issue(1002, 1) == (0xFFFFFFFA, 0xFFFFFFFF) and channels == [0]
    assert issue(100)[0] == 0
    assert issue(1002, 1) == (0xFFFFFFFA, 0xFFFFFFFF) and not channels
    assert issue(101)[0] == 0
    assert issue(1002, 9) == (0xFFFFFFFA, 0xFFFFFFFF) and not channels
    # Observed Boot1 residue after ON. A full pack conversion must use
    # new data, retaining bit 1 and all unrelated channel flags.
    store(ADC + 8, 0x10110)
    store(ADC + 0x108, 1, 0, 725)
    pending = 0x03323223
    samples[:] = [930] * 10
    assert issue(1002, 1) == (0, values[0])
    assert channels == [0] * 10 and pending == 0x03323222
    # During ordinary sampling a newly pending result is never consumed.
    pending |= 1
    assert issue(1002, 1) == (0xFFFFFFFA, 0xFFFFFFFF) and not channels
    # IRQ-owned or DMA completions must not be consumed even on resume.
    for enable, address in ((0x10111, 0), (0x10110, 0x12004000)):
        store(ADC + 8, enable)
        store(ADC + 0x10C, address)
        assert issue(100)[0] == issue(101)[0] == 0
        assert issue(1002, 1) == (0xFFFFFFFA, 0xFFFFFFFF) and not channels
        assert pending == 0x03323223
    pending = 0
    store(ADC + 0x10C, 0)
    for path in reports:
        profile, readings = replay(path)
        cpu.mem_write(STATE, profile)
        assert issue(1)[0] == 0
        for pin, raw, expected in readings:
            samples[:] = [raw] * 10
            assert issue(1002, pin) == (0, expected)
            assert channels == [pin - 1] * 10 and not samples
            print(f"{path.name} ADC{pin - 1} synthesized {raw} -> {expected} mV")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("live", type=Path)
    parser.add_argument("--sense", action="append", type=Path, default=[])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        command = adc(args.work, Path(tmp), args.live)
        test_driver(Path(command[2]).read_bytes(), tuple(args.sense))
    print("CX calibrated input, low readings, timeout and PMU restoration passed")

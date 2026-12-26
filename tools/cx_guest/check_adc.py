"""Exercise the CX's live sample interface with controlled ADC responses."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.adc import CONTROL, PROBE, STATE, adc

PMU = 0x900B0000
ADC = 0xC4000000
STACK = 0x12500000
REQUEST = STACK + 0x100
RETURN = STACK + 0x200


def test_driver(code: bytes) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    for page in (PROBE & ~4095, STACK, PMU, ADC, 0x900A0000):
        cpu.mem_map(page, 4096)
    cpu.mem_write(PROBE, code)

    def store(at: int, *words: int) -> None:
        cpu.mem_write(at, struct.pack(f"<{len(words)}I", *words))

    def read(at: int) -> int:
        return int.from_bytes(cpu.mem_read(at, 4), "little")

    store(0x900A0000, 0x10000101)
    store(PMU + 0x18, 0x123410, 0, 0x405010)
    store(ADC + 8, 0x02345678)
    pending = 0
    samples: list[int] = []
    channels: list[int] = []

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
            if samples:
                store(addr + 16, samples.pop(0))
                pending |= 3 << (4 * ch)

    cpu.hook_add(un.UC_HOOK_MEM_READ, on_read, begin=ADC, end=ADC + 4095)
    cpu.hook_add(un.UC_HOOK_MEM_WRITE, on_write, begin=ADC, end=ADC + 4095)

    def issue(op: int, pin: int = 0) -> tuple[int, int]:
        channels.clear()
        store(REQUEST, op, 0, 0xFFFFFFFF, pin)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_R1, REQUEST)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK + 4080)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        cpu.emu_start(CONTROL, RETURN, count=400000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 0xFF == 0x13
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK + 4080
        assert (read(PMU + 24), read(PMU + 32), read(ADC + 8)) == (0x123410, 0x405010, 0x02345678)
        return read(REQUEST + 8), read(REQUEST + 12)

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
    # Low supply switches to ADC3. A failed update must not corrupt the
    # previous scale. A subsequent high VSYS returns to the nominal reference.
    samples[:] = [440] * 10 + [nominal + 2] * 10 + [440] * 10
    status, mv = issue(1002, 3)
    assert status == 0 and mv < 3400 and read(STATE + 8) == nominal + 2
    assert channels == [2] * 10 + [3] * 10 + [2] * 10
    samples[:] = [440] * 10 + [0] * 10
    assert issue(1002, 3) == (0xFFFFFFFA, 0xFFFFFFFF) and read(STATE + 8) == nominal + 2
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("live", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        command = adc(args.work, Path(tmp), args.live)
        test_driver(Path(command[2]).read_bytes())
    print("CX calibrated input, low readings, timeout and PMU restoration passed")

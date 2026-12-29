"""Run 3.1 and 4.0.0 ADC and backlight handoffs on ARM without a ROM."""

import struct
import tempfile
import unittest
from pathlib import Path

import unicorn as uc
from check_cx_revisions import GPIO, OUT, PANEL, POWER_CACHE, PWM, launcher
from cx_guest.adc import PROBE, SIZE, STATE, _compile_adc
from cx_guest.check_adc import test_driver as exercise_adc


class EarlyCX(unittest.TestCase):
    def test_capture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            machine, _ = launcher(work, None)
            driver = _compile_adc(work).read_bytes()[: STATE - PROBE]
        cpu, put, read, call = machine.cpu, machine.write, machine.read, machine.call
        cpu.mem_map(PWM & ~4095, 4096, uc.UC_PROT_READ)
        put(PWM, 0)  # temporarily dimmed
        for direct in (True, False):
            if direct:
                sig, board, scale, cal = 0x102F0A10, 0x10AB28AC, 0x10A4267C, 0x10AB8584
                mon, panel, ref = 0x10AB8880, 0x10AD0FC8, 0x102F3418
                features, policy, nominal, reference = 5, 1, 1, 1
                gains = (1470, 1000, 1000, 2000, 2000, 2000, 2000)
            else:
                sig, board, scale, cal = 0x10386E70, 0x110B422C, 0x10FDF588, 0x110BA1A4
                mon, panel, ref = 0x110BA4A0, 0x110D6048, 0x103898FC
                features, policy, nominal, reference = 0x85, 2, 100, 100
                gains = (1490, 2000, 2000, 1000, 1000, 2000, 2000)
                cpu.mem_map(GPIO, 4096, uc.UC_PROT_READ)
            put(0x10000020, sig)
            put(board + 8, features)
            put(board + 36, 0x4C9E5F91)
            pairs = (2975, 3980) + (3000, 4000) * 6
            put(cal, 1, *pairs)
            put(cal + 0x48, 0x53454D41)
            put(scale + 4, *gains, 0xDEADBEEF if direct else reference)
            put(mon + (0xB0 if direct else 0x40), 0x53454D41)
            put(mon + (0x21C if direct else 0x218), 0x53454D41)
            put(mon + (0xD8 if direct else 0x108), 0x45564E54, 0, 0, 0x10000)
            put(mon + (0x1E0 if direct else 0), 7)
            put(mon + (0xF0 if direct else 4), 2)
            put(mon + (0xA0 if direct else 0x30), 3540)
            for i in range(5):
                put(mon + (0 if direct else 0x5C) + 24 * i, 3650 + i, 3620, 3520, 8, 2)
            put(ref, panel)
            put(panel + 4, 0xF00140)
            put(panel + 12, 282 + (462 << 16), 362 + (20 << 16), 0xDEADBEEF)
            put(panel + 0x58, panel + 4, 1, 0xFFFFFFEC)
            put(panel + 0x70, 362, 20)
            self.assertEqual(call("cx_capture_adc", OUT, POWER_CACHE), 0)
            data = bytes(cpu.mem_read(OUT, SIZE))
            expected = struct.pack("<HH23I", features, policy, nominal, reference, *gains, *pairs)
            self.assertEqual(data, expected)
            for n, value in ((43, 3654), (48, 3540), (49, 7), (50, 2), (51, 1)):
                self.assertEqual(read(POWER_CACHE + 4 * n), value)
            self.assertEqual(call("cx_capture_backlight", PANEL), 0)
            self.assertEqual(read(PANEL + 4), 342)
            self.assertEqual(read(PANEL + 24), 0)
            exercise_adc(driver + data)
            # Unrecognized feature bits must fail before narrowing to uint16_t.
            put(board + 8, features | 0x10000)
            self.assertEqual(call("cx_capture_adc", OUT, POWER_CACHE), 0xFFFFFFFF)
            put(board + 8, features)
            put(cal, 0)
            self.assertEqual(call("cx_capture_adc", OUT, POWER_CACHE), 0xFFFFFFFF)
            put(panel + 0x60, 400)
            self.assertEqual(call("cx_capture_backlight", PANEL), 0xFFFFFFFF)

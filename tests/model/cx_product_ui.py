"""Run with PYTHONPATH=tools:host python tests/model/cx_product_ui.py <paired build directory>.

This checks call arguments and menu action boundaries in the built ARM guest.
It requires close/, nest/ and ui/ under the same build directory. The stock
controls are stubs, so this test does not establish real rendering or storage.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from build_cx_close import BASE, NEST_ENTRY, SETTINGS_PAGE, symbols
from build_cx_resident import ROOT
from pn_ui_text import ALIASES, FIELDS, FOOTER, TEXT
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
)


def exercise(out: Path) -> None:
    syms = symbols(out / "close/close.elf") | symbols(out / "ui/welcome.elf")
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(0x10000000, 0x02000000)
    binary = (out / "close/close.bin").read_bytes()
    page = (out / "ui/settings.bin").read_bytes()
    cpu.mem_write(BASE, binary)
    cpu.mem_write(SETTINGS_PAGE, page)
    cpu.mem_write(SETTINGS_PAGE + 4096, (out / "ui/welcome.bin").read_bytes())
    phase, sectors = struct.unpack_from("<II", page, 8)
    revision = hashlib.sha256(binary + (out / "nest/nest.bin").read_bytes()).hexdigest()[:9]
    stop = 0x10004000
    lang = 0x11809000

    def word(addr: int) -> int:
        return int.from_bytes(bytes(cpu.mem_read(addr, 4)), "little")

    def put(addr: int, w: int) -> None:
        cpu.mem_write(addr, w.to_bytes(4, "little"))

    def string(addr: int) -> str:
        data = cpu.mem_read(addr, 800)
        i = next(i for i in range(0, 800, 2) if not data[i] and not data[i + 1])
        return bytes(data[:i]).decode("utf-16-le")

    # Only native calls are stubbed. Execute the linked ARM/Thumb UI,
    # including its real LZ4 decoder, offset tables and UTF-16 formatting.
    calls: list[tuple[str, ...]] = []
    mode = "about"
    width = 0

    def hook(u: Uc, pc: int, _length: int, _data: object) -> None:
        a, b, c = (u.reg_read(k) for k in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        result = 0
        if pc == NEST_ENTRY:
            assert (a, b) == (0, 4)
        elif pc == syms["pnret_original_settings"][0]:
            result = 0x11801000
        elif pc == 0x10061FFC:
            result = lang
        elif pc == 0x1025E0CC:
            calls.append(("item", string(a), hex(b)))
            result = 0x11803000
        elif pc == 0x1025E008:
            assert (a, b) == (0x11803000, 1)
        elif pc == 0x1025E0B0:
            assert (a, b) == (0x11801000, 0x11803000)
        elif pc == 0x10021968:
            result = 0 if mode == "fallback" else 1
        elif pc == 0x1004CAD4:
            result = width if mode == "about" else word(u.reg_read(UC_ARM_REG_SP)) * 7
        elif pc == 0x10041538:
            calls.append(("about", string(b), string(c)))
        elif pc == 0x10040F34:
            calls.append(("confirm", string(b), string(c)))
            result = 0x13F0
        elif pc == 0x1002D8CC:
            calls.append(("stock",))
        elif pc == 0x1004C998:
            result = 19
        elif pc == 0x1025E100:
            calls.append(("window", string(b)))
            result = 0x11801100
        elif pc == 0x1025E0FC:
            calls.append(("label", string(b)))
            result = 0x11801200
        elif pc == 0x1025E04C:
            calls.append(("textview", string(c)))
            result = 0x11801300
        elif pc == 0x10070390:
            calls.append(("button", string(b)))
            result = 0x11801400
        elif pc == 0x1025E1DC:
            calls.append(("visible",))
            result = 0x124F9
        elif pc == 0x1025E228:
            calls.append(("close",))
            result = 0x124F9
        else:
            result = 0x124F9
        u.reg_write(UC_ARM_REG_R0, result)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    # Exact external guest ABI entries used by this build.
    for site in (
        NEST_ENTRY,
        syms["pnret_original_settings"][0],
        0x10061FFC,
        0x1025E0CC,
        0x1025E008,
        0x1025E0B0,
        0x10021968,
        0x1004CAD4,
        0x10041538,
        0x10040F34,
        0x1002D8CC,
        0x1004C998,
        0x1025E100,
        0x1025E040,
        0x1025E03C,
        0x1025E1E4,
        0x1025DFA0,
        0x1025DFA4,
        0x1025DF9C,
        0x1025E0FC,
        0x105F6268,
        0x105F61F4,
        0x1025E04C,
        0x1025DF6C,
        0x1025DF68,
        0x10070390,
        0x1025E208,
        0x1025E1F8,
        0x1025E1F0,
        0x1025E1DC,
        0x1025E228,
    ):
        cpu.hook_add(UC_HOOK_CODE, hook, begin=site, end=site)

    def call(name: str, *args: int) -> int:
        cpu.reg_write(UC_ARM_REG_LR, stop)
        cpu.reg_write(UC_ARM_REG_SP, 0x113FF000)
        for reg, arg in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2), args, strict=False):
            cpu.reg_write(reg, arg)
        cpu.emu_start(syms[name][0], stop, count=1500000)
        assert cpu.reg_read(UC_ARM_REG_PC) == stop, name
        return int(cpu.reg_read(UC_ARM_REG_R0))

    raw = json.loads(
        (ROOT / "src/welcome/pn_welcome.json").read_text().replace("CX II CAS", "CX II")
    )
    for code in [*TEXT, *ALIASES, "xx"]:
        locale = ALIASES.get(code, code) if code != "xx" else "en"
        cpu.mem_write(lang, code.encode() + b"\0")
        label, question, about, on, off = TEXT[locale]
        calls = []
        mode = "about"
        assert call("pnret_cx64_settings") == 0x11801000
        assert calls == [("item", label + "...", "0x34"), ("item", about + "...", "0x35")]
        # Reject hover and exercise valid, unknown and extreme width metrics.
        for active, volume in enumerate((16, 32, 48, 64, 80, 0)):
            width = [0, 24, 97, 0xFFFFFFFF, 65, 0x7FFFFFFF][active]
            put(phase, active)
            put(sectors, volume * 512)
            calls = []
            call("pnret_cx64_activate", 0, 0x35, 0x14C09)
            assert not calls
            call("pnret_cx64_activate", 0, 0x35, 0x14C0B)
            assert len(calls) == 1 and calls[0][:2] == ("about", about)
            body = calls[0][2]
            keys = FIELDS[locale].split("|")
            keys.insert(3, "RAM")
            keys.insert(5, "Ndless")
            values = [
                "TI-Nspire™ CX",
                "4.5.0.1180",
                "6.4.0.74",
                "64 MiB",
                f"{volume} MiB" if volume else "—",
                on if active == 4 else off,
                revision,
            ]
            assert len(body) < 320 and [" ".join(line.split()) for line in body.splitlines()] == [
                key + " " + value for key, value in zip(keys, values, strict=True)
            ] + ["", FOOTER], body
        calls = []
        call("pnret_cx64_activate", 0, 0x34, 0x14C0D)
        assert calls == [("confirm", "phoeNirvana", question)]
        assert word(syms["pnret_cx64_receipt"][0] + 12) == 0
        # Both native controls must receive all four complete pages in order.
        for mode in ("labels", "fallback"):
            calls = []
            assert call("pnw_first_setup") == 1
            assert calls.pop(0) == ("stock",)
            strings = raw[locale]
            for page_i, body in enumerate(strings["pages"], 1):
                assert calls.pop(0) == ("window", strings["title"].format(page=page_i))
                if mode == "fallback":
                    assert calls[0][0] == "textview"
                elif page_i == 1 and locale == "en":
                    assert calls[0][0] == "label"
                text = ""
                while calls and calls[0][0] in ("textview", "label"):
                    text += calls.pop(0)[1]
                assert "".join(text.split()) == "".join(body.split()), text
                assert calls.pop(0) == ("button", strings["ok" if page_i == 4 else "next"])
                assert calls.pop(0) == ("visible",)
                assert calls.pop(0) == ("close",)
            assert not calls
    print(
        "PASS CX Settings 16 locales/fallback, 96 phase/size/width combinations, Return cancel, Welcome 128 dialogs"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    exercise(parser.parse_args().build)

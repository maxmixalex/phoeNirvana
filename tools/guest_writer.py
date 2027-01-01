"""Desktop-only 5.0 to 5.2 writer ABI. Operates on the phoeNirvana component in RAM."""

from typing import NamedTuple

from guest_link import _dest, _put, _word
from guest_touch51 import SKIP

# Restored argument loads in the original writer. Each must exactly match
# both the reference word and the original 5.2 word at its relocated site.
LOADS = {
    0x1005BD20: (0xE1A0000B, 0xE59D000C, 0x94),
    0x1005BD28: (0xE1A00007, 0xE1A00008, 0xB0),
    0x1005BD30: (0xE1A02006, 0xE1A02007, 0xCC),
    0x1005BD50: (0xE1A0200A, 0xE1A02009, 0xE8),
    0x1005BDE0: (0xE1A00009, 0xE1A0000B, 0x110),
    0x1005BE00: (0xE59D0010, 0xE1A00006, 0xFC),
}


class Services(NamedTuple):
    early_panel: bool
    before_python: bool
    legacy_writer: bool
    literal_entry: bool


def services(raw: bytes, symbols: dict[int, int]) -> Services:
    """Resolve once on the unmodified OS for either host layout.

    The short poll has only the sensor entry. The full interface also has
    I2C and callback anchors. The writer prologue and parameter layout vary
    independently of Python and of any optional Ndless SDK.
    """
    panel = {key for key in SKIP if key in symbols}
    if panel != {0x1001F4FC} and panel != set(SKIP):
        raise ValueError("incomplete sensor interface")
    legacy = set()
    for key, (modern, older, _) in LOADS.items():
        value = _word(raw, symbols[key])
        if value not in (modern, older):
            raise ValueError(f"unknown writer argument at {key:#x}")
        legacy.add(value == older)
    prologue = (_word(raw, symbols[0x1005BBE0]), _word(raw, symbols[0x1005BC08]))
    literal = prologue == (0xE59F2294, 0xE3A0E000)
    if (
        len(legacy) != 1
        or (literal and False in legacy)
        or (not literal and prologue != (0xE92D4FF0, 0xE1A04001))
    ):
        raise ValueError("inconsistent document writer layout")
    return Services(len(panel) == 1, 0x10366BC4 not in symbols, True in legacy, literal)


def matches(pc: int | None, old: int, actual: int) -> bool:
    if (pc, old, actual) in (
        (0x1005BBE0, 0xE92D4FF0, 0xE59F2294),
        (0x1005BC08, 0xE1A04001, 0xE3A0E000),
    ):
        return True
    return pc is not None and pc in LOADS and LOADS[pc][:2] == (old, actual)


def bind_writer(image: bytearray, symbols: dict[int, int], abi: Services) -> None:
    if not abi.legacy_writer:
        return

    def target(site: int) -> int:
        pc = symbols[site]
        addr = _dest(_word(image, pc), pc)
        if not 0x116C0000 <= addr < 0x116E0000:
            raise ValueError(f"unknown guard at {addr:#x}")
        return int(addr)

    def replace(addr: int, old: int, new: int) -> None:
        if _word(image, addr) != old:
            raise ValueError(f"unknown 5.2 writer ABI at {addr:#x}")
        _put(image, addr, new)

    frame = target(0x1005BC08)
    for old, new, offset in LOADS.values():
        replace(frame + offset, old, new)
    # XML length in r7, archive in r6. Reproduce native storage cleanup
    # argument order and the serializer object's direct pointer convention.
    for offset, old, new in (
        (0x40, 0xE1500006, 0xE1500007),
        (0x44, 0x03A06000, 0x03A07000),
        (0x48, 0x13A06001, 0x13A07001),
        (0x54, 0xE3560000, 0xE3570000),
        (0x118, 0xE1A00007, 0xE1A00008),
        (0x120, 0xE1A00009, 0xE1A0000B),
        (0x128, 0xE1A0000B, 0xE59D000C),
        (0x130, 0xE28D00B8, 0xE1A00004),
        (0x138, 0xE1A00005, 0xE1A00006),
    ):
        replace(frame + offset, old, new)
    # Context moved from sp+28 to sp+24. Keep sp+8 sticky state unchanged.
    replace(target(0x1005BDDC) + 0x24, 0xE5053014, 0xE5053010)
    if abi.literal_entry:
        # 5.1 loads r2 before pushing the registers. Return to the original
        # push after reproducing the PC-relative load with a local literal.
        # 5.1 failure return needs only r4, leaving a literal slot.
        entry = symbols[0x1005BBE0]
        if _word(image, entry + 4) != 0xE92D4FF0 or _word(image, entry + 8) != 0xE5923000:
            raise ValueError("unrecognized 5.1 document writer")
        replace(frame - 8, 0xE92D4FF0, 0xE59F2148)
        replace(frame + 0x144, 0xE59D0014, 0xE59FF044)
        replace(frame + 0x148, 0xE59FF040, _word(image, entry + 0x29C))
        # 5.1 zeroes lr after checking the document, not r3 before it.
        replace(frame, 0xE1A04001, 0xE3A0E000)
        replace(frame + 4, 0xE58D3008, 0xE58DE008)

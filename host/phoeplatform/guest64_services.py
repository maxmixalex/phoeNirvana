"""Guest 6.x NavNet service selection for resident-backed systems."""

import struct
from collections.abc import Callable
from typing import NamedTuple

_BASE = 0x10000000


class _Startup(NamedTuple):
    normal: int
    install: int
    callback: int
    handler: int
    next_service: int


# Only guest layout matters here. Host model, stock OS and Ndless are unrelated.
# These routines have different relative locations even within one OS release.
_STARTUPS = (
    _Startup(0x1003A0C4, 0x100BC538, 0x1003A9A0, 0x100BCEDC, 0x100B722C),  # 6.4.0.74 CAS
    _Startup(0x10039FB4, 0x100BC840, 0x1003A890, 0x100BD1E4, 0x100B7540),  # 6.4.0.74 non-CAS
    _Startup(0x1003A0B0, 0x100BC554, 0x1003A98C, 0x100BCEF8, 0x100B7248),  # 6.3.0.119 CAS
    _Startup(0x10039FA0, 0x100BC85C, 0x1003A87C, 0x100BD200, 0x100B755C),  # 6.3.0.119 non-CAS
    _Startup(0x1003A0AC, 0x100BC544, 0x1003A988, 0x100BCEE8, 0x100B7238),  # 6.2.0.333 CAS
    _Startup(0x10039F90, 0x100BC850, 0x1003A86C, 0x100BD1F4, 0x100B7550),  # 6.2.0.333 non-CAS
)


def _branch(site: int, target: int, *, link: bool) -> int:
    return (0xEB000000 if link else 0xEA000000) | (((target - site - 8) // 4) & 0xFFFFFF)


def omit_os_install(image: bytearray, patch: Callable[[int, bytes, bytes, str], None]) -> None:
    """Keep native File registration and omit the guest InstallOS service.

    This runs in the offline builder against the already bound guest. No
    original OS, NAND contents or signature verification routines are changed.
    """

    def matches(address: int, word: int) -> bool:
        pos = address - _BASE
        return image[pos : pos + 4] == struct.pack("<I", word)

    # The normal and fallback initializers load one shared InstallOS callback.
    # Resolve it once. Check both paths before asking the builder for any edits.
    candidates = [s for s in _STARTUPS if matches(s.normal + 0x40C, s.callback)]
    if len(candidates) != 1:
        raise ValueError("Unknown or ambiguous guest NavNet service layout")
    startup = candidates[0]
    sites = ((startup.normal, 0xE59F0404), (startup.normal + 0x120, 0xE59F02E4))
    following = startup.normal + 0x14
    expected = {
        startup.normal + 0x3F4: 0x4060,  # File
        startup.install + 0x5C: 0x4080,  # InstallOS service
        startup.install + 0x60: startup.handler,
        following: _branch(following, startup.next_service, link=True),
    }
    for site, load in sites:
        expected[site] = load
        expected[site + 4] = _branch(site + 4, startup.install, link=True)
    for address, word in expected.items():
        if not matches(address, word):
            raise ValueError(f"Unexpected guest NavNet layout at {address:#x}")

    # Both paths resume at the argument-free next initializer. Leave the
    # original service router to answer requests for an unavailable service.
    for site, load in sites:
        patch(
            site,
            struct.pack("<I", load),
            struct.pack("<I", _branch(site, following, link=False)),
            "omit guest NavNet InstallOS registration (0x4080)",
        )

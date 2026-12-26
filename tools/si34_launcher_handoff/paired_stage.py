"""Pair a second known PNCZ with its own decoder and pre-entry binding layout."""

import hashlib
import json
from pathlib import Path


def companion(primary: Path, other: Path) -> tuple[bytes, int]:
    """Only consume local build outputs. No executable input from a handheld."""
    prior = json.loads((other / "BUILD.json").read_text(encoding="utf-8"))
    if prior["schema"] != "si34-ordinary-launcher-live-VFS-build/2":
        raise ValueError("Expected a paired launcher build directory")
    original = (other / "payload.pncz.tns").read_bytes()
    base = 128 + int.from_bytes(original[12:16], "little")
    if (
        not 146 <= base < 0x700000
        or len(original) <= base
        or original[:4] != b"PNCZ"
        or hashlib.sha256(original).hexdigest() != prior["setup_payload"]["sha256"]
        or hashlib.sha256(original[:base]).hexdigest() != prior["paired_payload"]["sha256"]
    ):
        raise ValueError("Other payload does not match the paired build")
    current = (primary / "payload.pncz.tns").read_bytes()
    split = 128 + int.from_bytes(current[12:16], "little")
    if (
        current[:128] == original[:128]
        or current[108:128] != original[108:128]
        or current[split:] != original[base:]
    ):
        raise ValueError("Need distinct images with one board profile and disk dictionary")

    def layout(folder: Path) -> list[str]:
        return [
            s
            for s in (folder / "disk_family.h").read_text(encoding="ascii").splitlines()
            if not s.startswith(
                (
                    "#define PN_BASE_BYTES ",
                    "#define PN_SETUP_BYTES ",
                    "#define PN_DISK_PATH_OFFSET ",
                )
            )
        ]

    if layout(primary) != layout(other):
        raise ValueError("Incompatible storage identities or dictionary layout")
    for name in (
        "pn_nest_build.h",
        "pn_power_handoff.generated.h",
        "pn_cm31_service_handoff.generated.h",
        "expected_stock_code.h",
    ):
        if (primary / name).read_bytes() != (other / name).read_bytes():
            raise ValueError(f"Different board or runtime handoff in {name}")
    return original[:128], base

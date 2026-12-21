"""Build same-size opaque row replacements for the 6.4.0.74 guest."""

import hashlib
import subprocess
from collections.abc import Callable
from pathlib import Path

from elftools.elf.elffile import ELFFile

BASE = 0x10000000
# Pin surrounding live-in/out code as well as each replaced loop at build time.
ROWS = (
    (
        ".fill",
        0x34440,
        0x70,
        0x343D0,
        0x344D4,
        "f39ce39553eea0ae449dcb75292583df1f385cc8dbd7c50ada27f879ad252c21",
    ),
    (
        ".copy",
        0x2C640,
        0x78,
        0x2C488,
        0x2C7A4,
        "b8a1ae374a8b7ca3a3ab8354d883b86dbc500cdfff3553ff7ed4afda4ed3a098",
    ),
)


DAMAGE = (
    ".damage",
    0x66B04,
    0x30,
    0x6691C,
    0x66B8C,
    "9975f9926b4be0b35f98c4187c301b51b83dcc11b2624917be3840aed2b13a23",
)


def apply_raster(
    patch: Callable[[int, bytes, bytes, str], None],
    image: bytearray,
    compiler: Path | None,
    out: Path,
) -> list[Path]:
    if not compiler:
        raise ValueError("--fast-raster requires --compiler")
    source = Path(__file__).resolve().parents[1] / "src/compat/cx64_raster.S"
    obj = out / "cx64_raster.o"
    subprocess.run(
        [compiler, "-mcpu=arm926ej-s", "-marm", "-c", source, "-o", obj],
        check=True,
    )
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        if any(s["sh_type"] in ("SHT_REL", "SHT_RELA") for s in elf.iter_sections()):
            raise ValueError("raster loops must be self-contained")
        for name, offset, size, start, end, digest in (*ROWS, DAMAGE):
            if hashlib.sha256(image[start:end]).hexdigest() != digest:
                raise ValueError(f"unexpected guest context around {name}")
            section = elf.get_section_by_name(name)
            if section is None:
                raise ValueError(f"missing raster section {name}")
            code = section.data()
            if len(code) != size:
                raise ValueError(f"unexpected {name} length")
            before = bytes(image[offset : offset + size])
            patch(BASE + offset, before, code, f"6.4.0.74 RGB565 row{name}")
    return [source, Path(__file__)]

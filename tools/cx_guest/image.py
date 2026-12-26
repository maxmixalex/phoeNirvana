"""Read the public CX II software descriptor without loading the executable."""

from dataclasses import asdict, dataclass
from pathlib import Path
from struct import unpack
from zipfile import ZipFile


@dataclass(frozen=True)
class Image:
    product: str
    cas: bool
    version: str
    base: int
    flags: int
    declared_bytes: int
    stored_bytes: int

    @property
    def end(self) -> int:
        """File extent at the declared base, excluding runtime-only allocations."""
        return self.base + self.declared_bytes


def describe(header: bytes, size: bytes, stored_bytes: int) -> Image:
    """Interpret the 6.4 family fields common to TI-Nspire.tco2 and .tcc2."""
    if len(header) < 4 or header[:3] != b"\x00\x11\x01" or header[-1] != 0:
        raise ValueError("expected a CX II software descriptor")
    values: dict[int, bytes] = {}
    i = 3
    while i < len(header) - 1:
        if i + 2 > len(header) - 1:
            raise ValueError("truncated image tag")
        code = int.from_bytes(header[i : i + 2], "big")
        i += 2
        tag, length = code & 0xFFF0, code & 15
        if length >= 13:
            n = 1 << (length - 13)
            if i + n >= len(header):
                raise ValueError("truncated image field length")
            length = int.from_bytes(header[i : i + n], "big")
            i += n
        if length > len(header) - 1 - i:
            raise ValueError("truncated image field")
        data = header[i : i + length]
        if tag in (0x8010, 0x80E0, 0x8020, 0x8080):
            if tag in values and (tag != 0x8020 or values[tag] != data):
                raise ValueError("inconsistent image fields")
            values[tag] = data
        i += length
    model = values.get(0x8010)
    if model not in (b"1C", b"1D") or values.get(0x80E0) != bytes([model == b"1C"]):
        raise ValueError("unknown or inconsistent CX II edition")
    layout = values.get(0x8080, b"")
    if len(layout) != 8 or not size.strip().isdigit() or len(size) > 32 or stored_bytes <= 0:
        raise ValueError("invalid CX II image extent")
    base, flags = unpack(">II", layout)
    if base != 0x10000000 or not 0 < int(size) <= 64 << 20 or not values.get(0x8020):
        raise ValueError("invalid CX II image layout")
    assert model is not None
    return Image(
        model.decode("ascii"),
        model == b"1C",
        values[0x8020].decode("ascii"),
        base,
        flags,
        int(size),
        stored_bytes,
    )


def inspect(z: ZipFile) -> Image:
    for name, limit in (
        ("TI-Nspire.hdr", 4096),
        ("TI-Nspire.dat", 32),
        ("TI-Nspire.img", 64 << 20),
    ):
        if name not in z.namelist() or not 0 < z.getinfo(name).file_size <= limit:
            raise ValueError("missing or invalid update member " + name)
    return describe(
        z.read("TI-Nspire.hdr"), z.read("TI-Nspire.dat"), z.getinfo("TI-Nspire.img").file_size
    )


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("update", nargs="+", type=Path)
    for path in parser.parse_args().update:
        with ZipFile(path) as z:
            info = inspect(z)
            print(
                json.dumps(
                    {
                        **asdict(info),
                        "end_exclusive": hex(info.end),
                        "base": hex(info.base),
                        "flags": hex(info.flags),
                    }
                )
            )

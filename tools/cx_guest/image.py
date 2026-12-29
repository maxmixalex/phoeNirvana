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
    def suffix(self) -> str:
        return {"1C": "tcc2", "1D": "tco2", "1E": "tct2"}[self.product]

    @property
    def end(self) -> int:
        """File extent at the declared base, excluding runtime-only allocations."""
        return self.base + self.declared_bytes


def _version(data: bytes) -> bytes:
    """Canonical manifest form for releases with two OS version fields."""
    parts = data.split(b".")
    if len(parts) == 4 and len(parts[1]) == len(parts[2]) == 1:
        parts[1:3] = [parts[1] + parts[2]]
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError("invalid image version")
    parts[1] = parts[1].zfill(2)
    return b".".join(parts)


def describe(header: bytes, size: bytes, stored_bytes: int) -> Image:
    """Read the original CX II descriptor, with or without zero padding."""
    if len(header) < 4 or header[:3] != b"\x00\x11\x01":
        raise ValueError("expected a CX II software descriptor")
    values: dict[int, bytes] = {}
    i = 3
    while i < len(header):
        if not header[i] and not any(header[i:]):
            break
        if i + 2 > len(header):
            raise ValueError("truncated image tag")
        code = int.from_bytes(header[i : i + 2], "big")
        i += 2
        tag, length = code & 0xFFF0, code & 15
        if length >= 13:
            n = 1 << (length - 13)
            if i + n > len(header):
                raise ValueError("truncated image field length")
            length = int.from_bytes(header[i : i + n], "big")
            i += n
        if length > len(header) - i:
            raise ValueError("truncated image field")
        data = header[i : i + length]
        if tag in (0x8010, 0x80E0, 0x8020, 0x8080):
            if tag in values:
                # 6.0 spells 6.03.374 as 6.3.374, while 5.0 has both
                # 5.0.1683 and 5.0.0.1683 for manifest 5.00.1683.
                if tag != 0x8020 or _version(values[tag]) != _version(data):
                    raise ValueError("inconsistent image fields")
                data = _version(data)
            values[tag] = data
        i += length
    model = values.get(0x8010)
    # Exact arithmetic is a distinct edition. 5.0 encodes its flags on
    # two bytes, subsequent releases use a single byte.
    flags = values.get(0x80E0, b"")
    if (
        model is None
        or not 1 <= len(flags) <= 2
        or int.from_bytes(flags, "big") != {b"1C": 1, b"1D": 0, b"1E": 2}.get(model)
    ):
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

"""PNOS file installation manifest. Two paths refer to one stored ZIP member."""

import io
import struct
import zipfile
from typing import NamedTuple
from zlib import crc32

MAGIC = b"PNFILES1"
ENTRY = struct.Struct("<4IHH16s")
HEADER = struct.Struct("<8sII")
PYLIB = ("ti_hub.tns", "ti_image.tns", "ti_plotlib.tns", "ti_rover.tns", "ti_system.tns")
DIR, PACKAGE, EMBED, LOG, FILE = range(5)


def resource_key(name: str) -> int:
    """REL directory key for the short ASCII names used by the installer."""
    if not name or not name.isascii() or len(name) > 15:
        raise ValueError("expected a short resource name")
    value = 0
    for ch in name.upper():
        if not ch.isalnum() and ch not in "-_.":
            raise ValueError("invalid resource name")
        value = (((value << 1) | (value >> 15)) + (ord(ch) if ch.isalnum() else 0)) & 0xFFFF
    return value


class StockFiles(NamedTuple):
    manifest: bytes
    samples: int
    libraries: int

    @property
    def mask(self) -> int:
        # Same bits as the offline PNOS editor. Early updates predate Python.
        return (2 if self.samples else 0) | (1 if self.libraries else 0)


def stock_resources(outer: bytes, suffix: str) -> StockFiles:
    """Include every available option by default, independently of edition."""
    with zipfile.ZipFile(io.BytesIO(outer)) as archive:
        with zipfile.ZipFile(io.BytesIO(archive.read("samples.zip"))) as samples:
            count = len(samples.read("copysamples").splitlines()) // 2
        with zipfile.ZipFile(io.BytesIO(archive.read("resources.zip"))) as resources:
            libs = sum(("documents/PyLib/" + name) in resources.namelist() for name in PYLIB)
    if not count or libs not in (0, len(PYLIB)):
        raise ValueError("incomplete samples or Python library set")
    return StockFiles(resource_manifest(outer, suffix, python_libraries=bool(libs)), count, libs)


def install_manifest(outer: bytes, noncas: bool, python_libraries: bool) -> bytes:
    return resource_manifest(outer, "tco2" if noncas else "tcc2", python_libraries)


def resource_manifest(outer: bytes, suffix: str, python_libraries: bool) -> bytes:
    """Prepare resources independently from guest execution and PNOS identity."""
    if suffix not in ("tco2", "tcc2", "tct2"):
        raise ValueError("unknown resource edition")
    entries = bytearray()
    data = bytearray()

    def add(kind: int, name: str, parent: int, body: bytes, at: int = -1) -> None:
        if at == -1:
            at = len(data)
            if kind != LOG:
                data.extend(body)
        entries.extend(
            ENTRY.pack(
                kind, len(body), at, crc32(body), resource_key(name), parent, name.encode("ascii")
            )
        )

    with zipfile.ZipFile(io.BytesIO(outer)) as archive:
        embed = archive.read("embedresources.zip")
        offset = outer.find(embed)
        if offset < 0:
            raise ValueError("embedresources.zip must be stored verbatim")
        add(PACKAGE, "phoe-os." + suffix, 0, outer)
        add(EMBED, "phoe-embed.zip", 0, embed, offset)
        add(LOG, "phoe-log.bin", 0, b"\xff" * (2 << 20))
        if python_libraries:
            add(DIR, "documents", 0, b"")
            add(DIR, "PyLib", 4, b"")
            with zipfile.ZipFile(io.BytesIO(archive.read("resources.zip"))) as resources:
                for name in PYLIB:
                    add(FILE, name, 5, resources.read("documents/PyLib/" + name))
    return HEADER.pack(MAGIC, len(entries) // ENTRY.size, crc32(entries)) + entries + data

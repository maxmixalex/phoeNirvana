"""Resource and model inputs from an original CX II update."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

from .image import inspect

RESOURCES = ("samples.zip", "resources.zip", "embedresources.zip")


class Update:
    """Read the signed archive as supplied. The stock installer verifies it."""

    @property
    def model(self) -> str:
        return {"1C": "cx2-cas", "1D": "cx2", "1E": "cx2-t"}[self.image.product]

    @property
    def release(self) -> str:
        """Handheld version, including the maintenance digit (6.03 = 6.0.3)."""
        version = re.fullmatch(r"([0-9]+)\.([0-9])([0-9])\.([0-9]+)", self.version)
        if not version:
            raise ValueError("unexpected CX II version")
        return ".".join(version.groups())

    def __init__(self, source: Path):
        self.path = source
        with zipfile.ZipFile(source) as z:
            index = z.infolist()
            names = {f.filename for f in index}
            if len(index) != len(names) or not set(RESOURCES).issubset(names):
                raise ValueError("missing or duplicate update entries")
            if not index or index[0].filename != "manifest.txt" or index[0].file_size > 16384:
                raise ValueError("expected a CX II manifest")
            header = z.read("manifest.txt").splitlines()
            if len(header) < 2:
                raise ValueError("truncated CX II manifest")
            self.image = inspect(z)
            suffix = self.image.suffix.encode("ascii")
            self.version = header[1].strip().decode("ascii")
            if self.image.version != self.version or not re.fullmatch(
                rb"#\s*TI-Nspire\." + suffix + rb"\s*", header[0]
            ):
                raise ValueError("the OS descriptor does not match the manifest")

    def get(self, name: str, limit: int) -> bytes:
        with zipfile.ZipFile(self.path) as z:
            info = z.getinfo(name)
            if not 0 < info.file_size <= limit:
                raise ValueError(f"{name} exceeds its partition")
            return z.read(info)

    def resources(self) -> dict[str, bytes]:
        members = {k: self.get(k, 8 << 20) for k in RESOURCES}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as out:
            for key, data in members.items():
                with zipfile.ZipFile(io.BytesIO(data)) as nested:
                    if key == "samples.zip":
                        if nested.getinfo("copysamples").file_size > 128 * 1024:
                            raise ValueError("sample list is too large")
                        rows = nested.read("copysamples").decode("utf-8").splitlines()
                        names = set(nested.namelist())
                        if (
                            not rows
                            or len(rows) % 2
                            or any("locales/" + p not in names for p in rows[::2])
                        ):
                            raise ValueError("incomplete sample set")
                entry = zipfile.ZipInfo(key, (1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = 0o100444 << 16
                out.writestr(entry, data)
        name = "phoe-os." + self.image.suffix
        return {name: stream.getvalue(), "phoe-embed.zip": members["embedresources.zip"]}


class Package(Update):
    """The legacy blank-disk factory still assumes the 6.4 non-CAS layout."""

    def __init__(self, source: Path):
        super().__init__(source)
        if self.image.product != "1D" or self.version != "6.40.74":
            raise ValueError("this factory expects CX II non-CAS 6.4.0.74")

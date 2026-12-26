"""Run with PYTHONPATH=tools python tests/model/disk_pages.py <pages directory>."""

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from grow_disk import CX_PREFIX, PREFIX, SIZES, B, check, grow

ROOT = Path(__file__).resolve().parents[2]
CODEC = "legacy/CM24/source/boot/compressed"


def exercise(folder: Path, work: Path) -> None:
    rows = json.loads((folder / "family.json").read_text())["capacities"]
    volumes = {r["storage"]["sectors"] // 512: r["storage"] for r in rows}
    assert sorted(volumes) == list(SIZES)
    shutil.copyfile(folder / "disk.pages", work / "disk.pages")
    exe = work / "setup"
    subprocess.run(
        [
            "cc",
            "-O2",
            "-std=c11",
            "-D_DEFAULT_SOURCE",
            "-DZ7_SFX",
            "-Wall",
            "-Werror",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            f"-I{folder}",
            f"-I{CODEC}/vendor/7zip",
            "-Isrc/nest",
            "-Isrc/stock_container",
            "-Isrc/launcher_v2",
            "src/stock_container/pnsc_transaction.c",
            "src/launcher_v2/disk_setup.c",
            "src/launcher_v2/disk_grow.c",
            "src/nest/pn_nest_maintenance.c",
            "tests/model/si34_disk_setup_shim.c",
            f"{CODEC}/crc32.c",
            f"{CODEC}/vendor/7zip/Sha256.c",
            "-o",
            exe,
        ],
        cwd=ROOT,
        check=True,
    )

    def play(keys: str) -> int:
        return int(subprocess.check_output([exe, work, "ok", keys]))

    docs = work / "documents"
    docs.mkdir()
    # The standalone dictionary model uses a separate chosen system image.
    (docs / "payload.pncz.tns").touch()
    disk = docs / "disk.pnsc.tns"
    backup = docs / "backup.pnsc.tns"
    for slot, mib in enumerate(SIZES):
        uid = CX_PREFIX + bytes([mib])
        assert volumes[mib]["uuid"] == uid.hex()
        # Explicit Exit or Start after creation, then normal selection.
        assert play(f"2disk;1{slot + 1}21") == slot
        assert play("") == slot
        image = bytearray(disk.read_bytes())
        assert hashlib.sha256(image).hexdigest() == volumes[mib]["initial_container_sha256"]
        for page, at in ((0, 32), (1, 48), (6, 48)):
            assert image[page * B + at : page * B + at + 16] == uid
        if not slot:
            # Same length and valid container and journal CRCs, but the CAS UUID.
            foreign = image.copy()
            for page, at in ((0, 32), (1, 48), (6, 48)):
                block = foreign[page * B : (page + 1) * B]
                block[at : at + 15] = PREFIX
                check(block, 52 if not page else 64)
                foreign[page * B : (page + 1) * B] = block
            disk.write_bytes(foreign)
            assert play("") == -1 and disk.read_bytes() == foreign
            disk.write_bytes(image)
        if slot + 1 < len(SIZES):
            # Grow via the actual boot menu, retain backup, compare the entire
            # relocated disk and replay records against the independent PC tool.
            target = SIZES[slot + 1]
            assert play("512") == -1
            assert backup.read_bytes() == image
            assert play("") == slot + 1
            assert disk.read_bytes() == grow(image, target)
            backup.unlink()
        disk.unlink()
        (docs / "boot.pnmi.tns").unlink()
        assert sorted(p.name for p in docs.iterdir()) == ["payload.pncz.tns"]
        print(f"{mib} MiB OK", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as name:
        exercise(args.folder.resolve(), Path(name))

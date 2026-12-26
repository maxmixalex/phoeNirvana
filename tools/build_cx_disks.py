"""Build non-CAS 6.4 guest storage from a local .tco2 using the blank REL layout."""

import argparse
import hashlib
import json
import os
import tempfile
from pathlib import Path

from cx_guest.factory import blank, container
from cx_guest.package import Package
from grow_disk import SIZES, grow
from si34_launcher_handoff.disk_family import pack_pages


def create(package: Package, dest: Path) -> None:
    if os.path.lexists(dest):
        raise FileExistsError(dest)
    image = container(blank(package.resources()))
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        output = Path(tmp) / "family"
        output.mkdir()
        capacities = []
        for mib in SIZES:
            path = output / f"{mib}.pnsc"
            disk = image if mib == 16 else grow(image, mib)
            path.write_bytes(disk)
            capacities.append(
                {
                    "file": path.name,
                    "storage": {
                        "uuid": disk[32:48].hex(),
                        "initial_container_sha256": hashlib.sha256(disk).hexdigest(),
                        "sectors": mib * 512,
                    },
                }
            )
        family = output / "family.json"
        family.write_text(
            json.dumps(
                {"capacities": capacities, "guest": "cx2", "version": package.version}, indent=2
            )
            + "\n"
        )
        pack_pages(family, output)
        output.rename(dest)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("update", "output"):
        p.add_argument(name, type=Path)
    p.add_argument(
        "--cx-check",
        action="store_true",
        help="write only a fresh 16 MiB test disk in a new directory",
    )
    a = p.parse_args()
    package = Package(a.update)
    if a.cx_check:
        disk = container(blank(package.resources()))
        a.output.mkdir()
        (a.output / "cxcheck.pnsc.tns").write_bytes(disk)
    else:
        create(package, a.output)


if __name__ == "__main__":
    main()

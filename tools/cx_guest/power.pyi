"""The native implementation binds the original host suspend code in the private build."""

from pathlib import Path

START: int
END: int

def power(work: Path, out: Path, live: Path) -> list[str]: ...
def install_power(image: bytearray, out: Path) -> None: ...

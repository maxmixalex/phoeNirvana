"""The native implementation binds the original host suspend code in the private build."""

from pathlib import Path

def power(work: Path, out: Path, live: Path) -> list[str]: ...

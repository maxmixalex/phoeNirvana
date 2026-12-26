"""Build the self-contained WebUSB receiver. Only project assets are required."""

import base64
from pathlib import Path

root = Path(__file__).resolve().parent
html = (root / "template.html").read_text(encoding="utf-8")
for part in ("protocol", "storage", "usb", "ui"):
    script = (root / f"{part}.js").read_text(encoding="utf-8")
    assert "</script" not in script.lower()
    html = html.replace(f"/*__{part.upper()}__*/", script)
logo = root / "logo.png"
if not logo.is_file():
    logo = next(
        d / "assets/branding/logo.png"
        for d in root.parents
        if (d / "assets/branding/logo.png").is_file()
    )
html = html.replace("__LOGO__", base64.b64encode(logo.read_bytes()).decode("ascii"))
(root / "nand.html").write_bytes(html.encode("utf-8"))

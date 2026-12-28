"""Replay Scratchpad, Ctrl+On and On from a CX desktop in the headless Firebird model.

Start with an empty Scratchpad. Esc dismisses an open confirmation dialog.
The model observes PL111 control writes, not physical brightness. A screen-off
idle is not evidence of deep suspend. Require the SRAM WFI separately when
testing a long standby run.
"""

import argparse
import json
import os
import subprocess
from pathlib import Path

from run_si2_ui_step import KEYS

# cx_suspend_leaf.S preserves the stock SRAM WFI in the first 0xbc bytes.
SRAM_WFI = 0xA40010A8
PRESS = 3080


def replay(args: argparse.Namespace) -> None:
    out: Path = args.out
    out.mkdir(parents=True)
    wake = PRESS + args.wait_ms
    cmd = [
        str(args.model.resolve()),
        "--model",
        "cx",
        "--cx-asic",
        args.asic,
        "--nand-read-id",
        args.nand_id,
        "--snapshot-in",
        str(args.snapshot.resolve(strict=True)),
        "--max-guest-us",
        str((wake + 1700) * 1000),
        "--max-instructions",
        "10500000000",
        "--max-wall-seconds",
        "1400",
        "--summary",
        str(out / "report.json"),
        "--trace",
        str(out / "power.jsonl"),
        "--trace-limit",
        "0",
        "--io-trace-limit",
        "0",
        "--no-instruction-tail",
        "--frame-dir",
        str(out),
        "--watch-pc",
        hex(SRAM_WFI),
        "--watch-pc-limit",
        "4",
    ]
    if args.saving_pc:
        # Observe entry after the save and return from native notice dismissal.
        for pc in (args.saving_pc, args.saving_pc + 80):
            cmd.extend(("--watch-pc", hex(pc)))
    for ms in (1400, 2900, wake - 200, wake + 1500):
        cmd.extend(("--frame-at-us", str(ms * 1000)))
    for ms, key in (
        (100, "esc"),
        (500, "scratchpad"),
        (1650, "1"),
        (2000, "enter"),
        (3000, "ctrl"),
        (PRESS, "home"),
        (wake, "home"),
    ):
        row, col = KEYS[key]
        for offset, down in ((0, 1), (180, 0)):
            cmd.extend(("--key-at-us", str((ms + offset) * 1000), str(row), str(col), str(down)))
    env = os.environ.copy()
    env["PN_NAND_DELTA"] = str(out / "writes.delta")
    for key, path in (
        ("PN_AUDIT_SNAPSHOT_FLASH", args.flash),
        ("PN_AUDIT_SNAPSHOT_BOOT1", args.boot1),
    ):
        if path:
            env[key] = str(path.resolve(strict=True))
    with (out / "model.log").open("wb") as log:
        subprocess.run(cmd, stdout=log, stderr=log, env=env, check=True)


def result_row(out: Path, index: int) -> bytes:
    """Exclude cursor blink, status bar clock and battery icon."""
    frame = (out / f"frame-{index:03}.ppm").read_bytes()
    header = b"P6\n320 240\n255\n"
    if not frame.startswith(header) or len(frame) != len(header) + 320 * 240 * 3:
        raise ValueError("unexpected Firebird frame")
    return frame[len(header) + 29 * 960 : len(header) + 58 * 960]


def check(out: Path, saving_pc: int | None = None) -> dict[str, float | bool]:
    report = json.loads((out / "report.json").read_bytes())
    if (
        report["stop_reason"] != "guest-time-limit"
        or report["machine_resets"]
        or report["unsupported_accesses"]
    ):
        raise ValueError("incomplete model run, reset, or unsupported device access")
    events = [json.loads(line) for line in (out / "power.jsonl").read_bytes().splitlines()]
    keys = [
        ev
        for ev in events
        if ev["kind"] == "guest-time-key-event"
        and ev["pressed"]
        and (ev["row"], ev["col"]) == KEYS["home"]
    ]
    off, wake = keys
    start, end = off["applied_ns"], wake["applied_ns"]
    states = [
        (ev["guest_ns"], ev["lcd_control"] & 0x801) for ev in events if ev["kind"] == "power-state"
    ]
    before = [bits for t, bits in states if t < start]
    asleep = [(t, bits) for t, bits in states if start <= t < end]
    after = [(t, bits) for t, bits in states if t >= end]
    if not before or before[-1] != 0x801 or not asleep or asleep[-1][1] != 0:
        raise ValueError("missing On to Off transition")
    lamp = next(t for t, bits in asleep if not bits & 0x800)
    off_time = next(t for t, bits in asleep if not bits)
    if any(bits for t, bits in asleep if t > off_time):
        raise ValueError("LCD restarted before On")
    if not after or after[-1][1] != 0x801:
        raise ValueError("On failed to restore the LCD")
    on_time = next(t for t, bits in after if bits == 0x801)
    deep = any(
        ev["kind"] == "pc-watch"
        and ev["pc"] == SRAM_WFI
        and ev["opcode"] == 0xEE070F90
        and off["step"] < ev["step"] < wake["step"]
        for ev in events
    )
    result = result_row(out, 1)
    if result == result_row(out, 0) or result != result_row(out, 3):
        raise ValueError("Scratchpad did not change, or its first result changed across standby")
    timing: dict[str, float | bool] = {
        "lcd_power_off_ms": round((lamp - start) / 1e6, 2),
        "lcd_disable_ms": round((off_time - start) / 1e6, 2),
        "lcd_wake_ms": round((on_time - end) / 1e6, 2),
        "sram_standby_wfi_observed": deep,
    }
    if saving_pc:
        hits = {
            ev["pc"]: ev.get("guest_ns")
            for ev in events
            if ev["kind"] == "pc-watch" and off["step"] < ev["step"] < wake["step"]
        }
        enter, dismissed = hits.get(saving_pc), hits.get(saving_pc + 80)
        if enter is None or dismissed is None or not start <= enter <= dismissed <= lamp:
            raise ValueError("expected timed Saving events before power-off, check PC and model")
        timing.update(
            to_notice_helper_ms=round((enter - start) / 1e6, 2),
            notice_helper_ms=round((dismissed - enter) / 1e6, 2),
            after_dismiss_to_power_off_ms=round((lamp - dismissed) / 1e6, 2),
        )
    return timing


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("model", type=Path, help="headless Firebird executable")
    cli.add_argument("snapshot", type=Path)
    cli.add_argument("out", type=Path, help="new output directory")
    cli.add_argument("--asic", default="0x10000101")
    cli.add_argument("--nand-id", default="0x98a18015")
    cli.add_argument("--flash", type=Path, help="rebind moved model flash")
    cli.add_argument("--boot1", type=Path, help="rebind moved model Boot1")
    cli.add_argument("--wait-ms", type=int, default=3000, help="interval between On presses")
    cli.add_argument("--require-deep", action="store_true", help="fail without SRAM standby WFI")
    cli.add_argument(
        "--max-off-ms", type=int, help="optional regression limit from On to PL111 power off"
    )
    cli.add_argument(
        "--saving-pc",
        type=lambda value: int(value, 0),
        help="native notice helper PC for this guest, requires timed pc-watch events",
    )
    args = cli.parse_args()
    if args.wait_ms < 1500:
        cli.error("wait at least 1500 ms between On presses")
    replay(args)
    timing = check(args.out, args.saving_pc)
    print(json.dumps(timing))
    if args.require_deep and not timing["sram_standby_wfi_observed"]:
        cli.error("SRAM standby WFI was not observed")
    if args.max_off_ms is not None and timing["lcd_power_off_ms"] > args.max_off_ms:
        cli.error("power-off time exceeded requested limit")


if __name__ == "__main__":
    main()

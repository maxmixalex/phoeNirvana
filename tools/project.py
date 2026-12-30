"""Run the source-only development checks from any directory."""

import argparse
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
BOOT = "legacy/CM24/source/boot"
CODEC = f"{BOOT}/compressed"
PYTHON = (
    "tools/boot_disk39.py",
    "tools/boot_layers.py",
    "tools/boot_package.py",
    "tools/guest_link.py",
    "tools/guest_touch51.py",
    "tools/guest_writer.py",
    "tools/check_shared_build.py",
    "tools/stock_storage_layout.py",
    "tools/guest_parity.py",
    "tools/guest_memory.py",
    "tools/guest_keypad.py",
    "tools/check_guest_keypad.py",
    "tools/guest_io.py",
    "tools/check_guest_memory.py",
    "tools/guest_about.py",
    "tools/cx_guest/usb_power.py",
    "tools/check_guest_parity.py",
    "tools/check_guest_identity.py",
    "tools/check_guest_ndless.py",
    "tools/check_host_models.py",
    "tools/check_storage_panels.py",
    "tools/check_disk_shrink.py",
    "tools/guest_ndless.py",
    "tools/check_guest_usb.py",
    "tools/cx_guest/check_boot_plate.py",
    "tools/cx_guest/check_prefetch.py",
    "tools/resident_pages.py",
    "tools/resident_sparse.py",
    "tools/transfer_space.py",
    "tools/check_transfer_space.py",
    "tools/resident_fast.py",
    "tools/check_resident_fast.py",
    "tools/vbf_regions.py",
    "tools/cx_nand_wait.py",
    "tools/cx_guest/check_cx_nand_wait.py",
    "tools/cx_guest/check_retained.py",
    "tools/cx_guest/check_vbf_regions.py",
    "tests/test_boot_package.py",
    "tests/test_compact_runtime.py",
    "tests/test_release_editions.py",
    "tests/test_pnos_resources.py",
    "tests/test_boot_arrows.py",
    "tests/test_boot_disk39.py",
    "tools/cx_guest/blocks.py",
    "tools/cx_guest/model_api.py",
    "tools/cx_guest/product_ui.py",
    "tools/cx_guest/splash.py",
    "tools/pn_ui_text.py",
    "tests/model/cx_product_ui.py",
    "tools/cx_guest/nest.pyi",
    "tools/cx_guest/power.pyi",
    "tools/cx_guest/critical.pyi",
    "tools/cx_guest/check_launcher.py",
    "tools/cx_guest/check_overlay.py",
    "tools/cx_guest/check_sleep.py",
    "tools/cx_guest/check_stack.py",
    "tools/cx_guest/diagnostics.py",
    "tools/cx_guest/channels.py",
    "tools/cx_guest/mount_progress.py",
    "tools/cx_guest/check_mount_progress.py",
    "tools/cx_guest/launcher.py",
    "tools/cx_guest/board_flags.py",
    "tools/cx_guest/bootdata.py",
    "tools/cx_guest/check_board_flags.py",
    "tools/cx_guest/check_bootdata.py",
    "tools/cx_guest/check_clock_gate.py",
    "tools/cx_guest/check_logfile.py",
    "tools/cx_guest/return_menu.py",
    "tools/cx_guest/stage.py",
    "tools/cx_guest/transition.py",
    "tools/test_cx_owner.py",
    "tools/test_cx_stage.py",
    "build.py",
    "tools/project.py",
    "tools/grow_disk.py",
    "tools/si34_state_writer.py",
    "tools/si34_launcher_handoff/disk_family.py",
    "tools/si34_launcher_handoff/paired_stage.py",
    "tools/cx64_raster.py",
    "tools/test_cx64_raster_arm.py",
    "tools/test_cx_model.py",
    "tools/prepare_cx.py",
    "tools/prepare_cx2.py",
    "tools/cx_guest/__init__.py",
    "tools/cx_guest/package.py",
    "tools/cx_guest/image.py",
    "tools/cx_guest/factory.py",
    "tools/cx_guest/check_abi.py",
    "tools/cx_guest/check_storage.py",
    "tools/build_cx_stream.py",
    "tools/build_cx_gate.py",
    "tools/build_cx_close.py",
    "tools/test_cx_close.py",
    "tools/cx_guest/stock_entry.py",
    "tools/cx_guest/split.py",
    "tools/cx_guest/recover.py",
    "tools/cx_guest/log_request.py",
    "tools/cx_guest/irq_delay.py",
    "tools/cx_guest/check_irq_delay.py",
    "tools/cx_guest/close.py",
    "tools/cx_guest/check_log_request.py",
    "tools/cx_guest/board_io.py",
    "tools/cx_guest/backlight.py",
    "tools/cx_guest/check_backlight.py",
    "tools/test_cx_gate.py",
    "tools/cx_guest/otg.py",
    "tools/cx_guest/early.py",
    "tools/cx_guest/check_early.py",
    "tools/cx_guest/display.py",
    "tools/cx_guest/adc.py",
    "tools/cx_guest/check_adc.py",
    "tools/cx_guest/native.py",
    "tools/cx_stream.py",
    "tools/cx_guest/boot.py",
    "tools/cx_guest/transport.py",
    "tools/cx_guest/paired.py",
    "tools/test_guest64_services_arm.py",
    "tests/test_cx_transport.py",
    "tools/build_cx_disks.py",
    "tools/cx_stock_bindings.py",
    "tools/cx_host_services.py",
    "tools/cx_power_layout.py",
    "tools/check_cx_revisions.py",
    "tests/test_cx_early_power.py",
    "tests/test_guest_about_location.py",
    "tools/cx_live_bindings.py",
    "tools/build_cx_resident.py",
    "tools/test_cx_stock.py",
    "tools/test_cx_resident.py",
    "tools/cx64_raster_handoff.py",
    "tools/cx64_raster_model.py",
    "tests/test_cx_guest.py",
    "tests/test_cx_abi.py",
    "tests/test_manuf.py",
    "tests/test_cx_power.py",
    "tests/test_nand_inspect.py",
    "tools/nand/inspect_raw.py",
    "tests/test_instances.py",
    "tools/cx_gui/build.py",
    "tests/model/disk_pages.py",
    "tests/test_disk_family.py",
    "tests/test_disk_expansion.py",
    "tests/test_sparse.py",
    "tools/nand/page/nfc_binding.py",
    "tools/nand/web/build_receiver.py",
)
CX_TESTS = (
    "tools/test_cx_live.py",
    "tools/test_cx_disks.py",
    "tools/cx_guest/volume.py",
    "tools/cx_guest/rel.py",
    "src/cx_power",
    "src/cx_check",
)
NAND_TESTS = (
    "tools/nand/device/check_capture.py",
    "tools/nand/device/check_packet.py",
    "tools/nand/page/check_raw.py",
    "tools/nand/web/test_browser.py",
)
NAND_ARM = (
    "tools/nand/device/capture.c",
    "tools/nand/device/link_cm.c",
    "tools/nand/device/link_cx.c",
    "tools/nand/device/mem.c",
    "tools/nand/page/cx_raw_read.c",
)
PLATFORM = (
    "host/phoeplatform/guest64_sync.py",
    "host/phoeplatform/guest64_usb.py",
    "host/phoeplatform/board.py",
    "host/phoeplatform/guest64_services.py",
)
IDENTITY = (f"{BOOT}/src/platform_identity.c", "tests/model/platform_identity.c")
C = (
    *IDENTITY,
    "src/launcher_v2/pn_block.c",
    "src/boot_storage/pn_cx_disk.c",
    "src/cx_power/monitor.c",
    "src/cx_check/guest.c",
    "src/cx_check/check.c",
    "src/cx_power/handoff.c",
    "src/cx_power/charge_events.c",
    "src/board_info/capture.c",
    f"{CODEC}/memory.c",
    f"{CODEC}/crc32.c",
    f"{CODEC}/pn_compressed.c",
    "src/boot_hash/pn_sha256_armv5.c",
    "src/launcher_v2/disk_grow.c",
)
FORMAT_ONLY = (
    "tests/model/blocks.c",
    "src/launcher_v2/pn_block.h",
    "src/launcher_v2/pn_cx_nest.c",
    "src/boot_display/pn_cx_splash.c",
    "src/boot_display/pn_cx_surface.h",
    "src/lifecycle/guest_about.c",
    "src/lifecycle/guest_identity.h",
    "src/lifecycle/guest_fs_sync.inc",
    "src/lifecycle/guest_inner_return.inc",
    "src/lifecycle/guest_outer_return.inc",
    "src/lifecycle/guest_return_menu.inc",
    "src/save_service/guest_namespace.inc",
    "src/lifecycle/guest_log_pause.inc",
    "src/identity/pn_cm_usb_info.c",
    "src/identity/pn_cm_usb_info.h",
    "src/power/pn_cx_on.h",
    "src/cx64_boot/pn_cx_trace.c",
    "src/cx64_boot/pn_cx_stage.h",
    "src/launcher_v2/pn_cx_flat.c",
    "src/launcher_v2/pn_cx_flat.h",
    "src/launcher_v2/pn_cx_launcher.c",
    "tests/model/cx_stage_put.c",
    "src/lifecycle/cx64/cx64_return_menu.c",
    "src/bootdata/cx_bootdata.c",
    "src/cx_check/stage.c",
    "src/launcher_v2/cx_stage.c",
    "src/launcher_v2/cx_stage.h",
    "src/launcher_v2/pn_cx_record.c",
    "src/launcher_v2/pn_cx_record.h",
    "src/launcher_v2/pn_cx_storage.c",
    "src/launcher_v2/pn_cx_storage.h",
    "tests/model/cx_owner.c",
    "tests/model/cx_stage.c",
    "tests/model/cx_transfer.c",
    *NAND_ARM,
    "src/boot_display/pn_cx_scanout.h",
    "src/boot_display/pn_cx_scanout.c",
    "src/boot_storage/pn_cx_disk.h",
    "src/boot_storage/pn_instance.h",
    "src/cx_power/cx_power.h",
    "tools/cx_guest/logical_adapter.c",
    "src/cx_power/stock.c",
    "src/cx_power/sense.c",
    "src/cx_power/levels.c",
    "src/cx_power/stock_layout.h",
    "src/cx_power/stock_early.inc",
    "src/launcher_v2/pn_cx_host.h",
    "src/cx_power/monitor.h",
    "src/cx_power/handoff.h",
    "tests/model/cx_power.c",
    "src/cx_power/charge_events.h",
    "src/save_service/pn_guest_64.h",
    "src/save_service/pn_guest_lifecycle64.h",
    "src/save_service/pn_guest_ui64.h",
    "src/lifecycle/cx64/cx64_logfile.c",
    "tests/model/cx_stream.c",
    "tests/model/cx_gate.c",
    "tests/model/cx_close.c",
    "src/lifecycle/cx64/cx64_close_storage.c",
    "src/cx_power/cx_guest_backlight.c",
    "src/cx_power/cx_wait_ticks.h",
    "src/cx_power/cx_guest_adc.c",
    "src/cx_power/cx_guest_adc.h",
    "src/cx_power/cx_capture_adc.c",
    "src/boot_display/pn_cx_guest_display.c",
    "tools/nand/device/link.h",
    "tools/nand/device/raw_read.h",
    f"{BOOT}/include/pn_platform_identity.h",
    f"{CODEC}/pn_compressed.h",
    "src/launcher_v2/disk_ui.h",
    "src/launcher_v2/disk_ui.c",
    "src/launcher_v2/disk_setup.h",
    "src/launcher_v2/boot_package.h",
    "src/launcher_v2/boot_package.c",
    "src/launcher_v2/pn_switch.h",
    "src/launcher_v2/pn_switch.c",
    "src/launcher_v2/pn_switch_io.h",
    "src/launcher_v2/pn_switch_io.c",
    "src/resident/pn_switch_reader.h",
    "src/launcher_v2/boot_arrows.h",
    "tests/model/boot_arrows.c",
    "src/launcher_v2/boot_disk39.inc",
    "src/launcher_v2/boot_update.inc",
    "src/launcher_v2/disk_sparse.inc",
    "src/launcher_v2/disk_repack.inc",
    "src/launcher_v2/disk_compact.inc",
    "src/launcher_v2/disk_shrink.c",
    "src/stock_container/pn_storage_info.h",
    "src/lifecycle/guest_storage.h",
    "src/save_service/pn_transfer_space.c",
    "src/stock_container/pn_sparse.h",
    "src/resident/pn_sparse_io.c",
    "tests/model/sparse_volume.c",
    "src/launcher_v2/disk_expand.inc",
    "src/launcher_v2/disk_grow.h",
    "src/launcher_v2/disk_setup.c",
    "tests/model/si34_disk_setup_shim.c",
    "tests/model/named_disk.c",
    "tests/model/runtime_reader.c",
    "tests/model/grow.c",
)
FLAGS = (
    "-Isrc/boot_storage",
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    f"-I{BOOT}/include",
    f"-I{CODEC}",
    f"-I{CODEC}/vendor/7zip",
    "-DZ7_SFX",
)
CHECKS = ("lint-check", "format-check", "type-check", "c-format-check", "c-tidy", "identity")


def run(*args: str) -> None:
    print("+", *args, flush=True)
    subprocess.run(args, check=True, cwd=ROOT)


def check(task: str) -> None:
    if task == "lint-check":
        run("ruff", "check", "--select", "E9,F821,F822,F823", ".")
        run("ruff", "check", *PYTHON, *PLATFORM, *NAND_TESTS, *CX_TESTS)
    elif task == "format-check":
        run("ruff", "format", "--check", *PYTHON, *PLATFORM, *NAND_TESTS, *CX_TESTS)
    elif task == "type-check":
        run("mypy", "--explicit-package-bases", *PYTHON)
        # The parent package also imports the legacy, untyped CM catalog.
        run("mypy", "--follow-imports=skip", *PLATFORM)
    elif task == "c-format-check":
        run("clang-format", "--dry-run", "--Werror", *C, *FORMAT_ONLY)
    elif task == "c-tidy":
        run("clang-tidy", "--quiet", *C, "--", *FLAGS)
        # The native IO request has 32-bit pointers. Its ABI uses absolute
        # firmware addresses for the device table and service entry points.
        for target in ("CX", "CM"):
            run(
                "clang-tidy",
                "--quiet",
                "--checks=-performance-no-int-to-ptr",
                NAND_ARM[0],
                *(NAND_ARM[1:] if target == "CX" else ()),
                "--",
                "--target=arm-none-eabi",
                "-ffreestanding",
                f"-DPN_{target}",
                "-Itools/nand/device",
                *FLAGS,
            )
        with TemporaryDirectory() as folder:
            # Shape-only declarations for analysis without any private inputs.
            root = Path(folder)
            (root / "disk_font.private.h").write_text(
                "#include <stdint.h>\n"
                "struct pn_boot_glyph {uint8_t advance,width;int8_t bearing;uint8_t rows[13];};\n"
                "extern const uint8_t pn_boot_font_map[95];\n"
                "extern const struct pn_boot_glyph pn_boot_font_glyphs[];\n"
            )
            (root / "disk_family.h").write_text(
                "#include <stdint.h>\n#define PN_DISK_COUNT 5u\n"
                "extern const uint8_t pn_disk_id[5][32],pn_cx_disk_id[5][32];\n"
            )
            run(
                "clang-tidy",
                "--quiet",
                "src/launcher_v2/boot_package.c",
                "src/launcher_v2/pn_switch.c",
                "src/launcher_v2/pn_switch_io.c",
                "src/launcher_v2/disk_setup.c",
                "src/launcher_v2/disk_ui.c",
                "--",
                *FLAGS,
                "-DPN_UNIFIED",
                "-Isrc/boot_display",
                "-Isrc/nest",
                "-Isrc/stock_container",
                f"-I{root}",
            )
    elif task == "identity":
        with TemporaryDirectory() as folder:
            exe = str(Path(folder) / "identity")
            run(
                "cc",
                *FLAGS,
                "-Isrc/launcher_v2",
                "src/launcher_v2/pn_block.c",
                "tests/model/blocks.c",
                "-o",
                exe,
            )
            run(exe)
            run("cc", *FLAGS, *IDENTITY, "-o", exe)
            run(exe)
            for test in ("test_launcher_animation", "test_boot_animation"):
                run(
                    "cc",
                    *FLAGS,
                    "-Isrc/boot_display",
                    f"tests/{test}.c",
                    "src/boot_display/pn_boot_animation.c",
                    "src/boot_display/pn_launcher_animation.c",
                    "-o",
                    exe,
                )
                run(exe)
    elif task == "format":
        run("ruff", "format", *PYTHON, *PLATFORM, *NAND_TESTS, *CX_TESTS)
        run("clang-format", "-i", *C, *FORMAT_ONLY)
    elif task == "static-check":
        for name in CHECKS:
            check(name)
    else:
        raise ValueError(task)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=(*CHECKS, "format", "static-check"))
    check(parser.parse_args().task)

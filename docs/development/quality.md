# Source checks

Use Linux with Python 3.11 or 3.12, make, GCC, G++ and zlib headers. Run from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-quality.txt
python build.py static-check
python build.py check
python build.py model
```

The first command group matches CI. With Node.js installed, the host suite also runs the WebUSB protocol tests. Lupa supplies Lua 5.1 for the state writer tests. Without it, the host runner skips the Lua execution cases. The model target builds the interpreter in a disposable directory.

| Command after python tools/project.py | Scope |
| --- | --- |
| lint-check | Ruff syntax and undefined names across first-party Python, then the stricter rules for the maintained file list |
| format-check, type-check | Ruff format and strict mypy on the entry points, PNOS and Runtime builders, state writer packer, disk family packer, offline disk growth and raster tools |
| c-format-check, c-tidy | clang-format and clang-tidy on platform identity, its fixture, the portable decoder, CRC, memory, hash adapter, launcher menus and installer with synthetic declarations |
| identity | Compile and execute the synthetic manufacturer and OS profile cases |
| format | Rewrite formatting on the maintained list only |

The lists live in tools/project.py. Add touched modules with their build flags as they become independent of generated headers. The NAND sender uses the 32-bit ARM ABI in clang-tidy, with integer-to-pointer casts allowed for stock IO symbols. Other standalone C checks use the host ABI. They exclude the optional Annex K replacement suggestion because the freestanding target has no Annex K library. ARM assembly, private build steps and third-party libraries need their own tests. Unicorn and pyelftools are optional for host checks and outside strict type analysis.

## ARM decoder without a firmware image

Install an arm-none-eabi GCC toolchain, pyelftools and Unicorn 2.1 or later. This checks a synthetic stream, truncated data, integrity failures, alignment and overlapping matches.

```sh
python -m pip install pyelftools==0.33 unicorn==2.1.4
make -C legacy/CM24/source/boot/compressed TOOLCHAIN=arm-none-eabi- OUT="$PWD/out/decoder"
python tools/test_si34_decoder_linear_arm.py --elf out/decoder/decoder.elf
```

See [component notes](../BUILD.md) for optional historical tests. No check requires a connected calculator.

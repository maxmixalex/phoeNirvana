# Private dependencies and incomplete native rebuild

The public repository cannot produce a complete native system by itself. The original research workspace binds inputs by exact sizes and hashes; this publication does not replace them with approximations.

| Dependency | Why it is absent | Effect |
| --- | --- | --- |
| Stock OS, Boot1/Boot2, extracted storage/runtime code | Proprietary firmware or derivatives | Full firmware composition and firmware-specific ARM tests are unavailable |
| NAND/manufacturing dumps, RAM captures, paired snapshots | Device state and potentially personal data | Historical native execution and recovery receipts cannot be replayed from this checkout |
| TNS documents, samples, screenshots, fonts and graphics | User content or proprietary assets | UI/document/resource regressions need privately authorized fixtures |
| Firmware-derived power leaf, native header vector, displaced-instruction wrappers and byte guards | Embedded stock or derived instruction/data material | Some native build and observation modules intentionally remain incomplete |
| Legacy compatibility/runtime fragments with incomplete redistribution provenance | Licensing has not been established for public export | Those portions must remain outside public history |
| Historical input locks, qualification files and full evidence | Private locations, dependencies, and run identity | Old source interfaces remain, but their claims need the original private evidence |
| ARM toolchain and optional emulation/disassembly packages | External build environment | Native tooling may additionally need the exact independently provisioned toolchain |

Use only lawfully held inputs and preserve their identities in a private workspace. Do not commit firmware bytes, firmware-derived generated headers, device serials, private paths, credentials, document contents, or private recovery links. No external license is accepted or granted by this source export.

A private build must also restore the exact excluded source fragments listed in `EXCLUSIONS.md`; public source hashes differ where machine-specific paths were replaced. Historical byte-pinning contracts must be checked against their private baseline, not weakened to accept this public export.

The Nest source increment includes the portable engine, bounded tree inventory,
CM24 and stock31 adapters, trusted root handoff, resident gateway integration,
native probe source, and a fixed two-bank layout validator. Its synthetic host
tests are complete in this checkout. The optional native builder still imports
`tools/build_si34_save_publish.py` and `tools/si34_cm24_return.py`; both remain
excluded because their original versions contain stock instruction guards.
`tools/build_si3_runtime.py` remains excluded for the same reason. Do not copy
those private versions into public history to make an import succeed. The
public [Nest candidate metadata](nest-candidate-metadata.json) describes only
identity and layout; it does not replace the private catalog or admit a build.

The additional directory initialization, capacity policy and scoped directory
result observers are project source. Observer derivation requires an exact
privately supplied original image and produces two guarded branch replacements
only in a private derived image. Neither original instruction words nor the
generated replacements and receipts are included here. Native setup/capacity
and controller-model probes retain their exact private input requirements;
their presence does not make a complete native build reproducible from the
public checkout or grant whole-system qualification.

The native battery and memory observers additionally require their exact
private runtime, accepted endpoint and component inputs. ADC component tests
use a separately generated model closure that is not added by this increment.
The USB v3 runner and endpoint reader contain source and identity metadata;
they require paired private model, Boot1, media, time and snapshot inputs.
Measured GET receipts are not verified backups without an exact expected
digest. None of these optional tools downloads or redistributes the inputs.

The optional PN0306 v3 Save cut-admission wrapper also checks the excluded
`tools/build_si34_save_publish.py` and `tools/si34_cm24_return.py` as part of its
private source closure. Its source and synthetic tests are publishable, but the
public checkout cannot supply actual control/cut prerequisites. Execution needs
the unchanged resident ELF, the exact final Boot/Nest/Save module manifests and
source captures, an accepted ordinary Home and completed normal Save, and paired
private model, firmware, media and snapshot inputs. These must remain private.
Its synthetic checks need `pyelftools`; they do not use the private overlay.
The model/launcher inspection import is deferred until actual snapshot
validation. That execution path still requires the excluded `build_si3_runtime`
dependency and keeps all of its original checks. The optional synthetic module
is separate from the default standard-library public suite.

The bounded native browser adds a separate fixed 16 KiB reservation to the
explicit 1868 KiB product layout. Its portable file/tree engine is source-only
testable. The original browser prologue trampolines and native builder remain
private; `verify_browser_function_imports.py` therefore needs that private
builder and an actual paired module. Existing application clipboard memory
guards are not replaced by the portable component tests.

The optional Nest startup progress import requires the exact original project
display module manifest and executable ARM function. Boot recovery requires
the same display manifest; runtime checks compare its actual module bytes.
The old Nest modules without this optional dependency remain readable. No
unpaired fixed-address display fallback is supplied.

Retained storage/capacity recovery helpers additionally require their exact
private initial containers, immutable baseline receipts and source-checked
dependency pages. They recheck retained bytes and explicitly do not claim to
regenerate their original seeds or inherit new-candidate execution approval.
The frame-only capture wrapper requires the unchanged private ordinary-runner
inputs and records model framebuffer samples, not physical panel refresh.

## R10 source continuation

The optional Ndless integration contains project synchronization and lifecycle
code plus the selected upstream resource identity, not the upstream runtime
payload. Obtain and retain the matching resource only under its own license.
No official installer trigger is added or exercised by this source export.

`tools/si34_boot_font.py` can read an explicitly supplied, authorized NAND and
checks the exact complete unencrypted Boot2 and font hashes. Its generated
font/header and provenance remain private. Its public form omits only the
redundant literal vector-word check after the full Boot2 identity check.
`tools/build_si34_boot_display.py` retains the existing public preimage
derivation; it does not restore embedded original instruction words.

The released-boot-frame component requires its exact paired display and font
module, a strictly admitted private endpoint and the native allocator input.
The full private runtime-builder change remains excluded. A public checkout
therefore does not compose or qualify a complete firmware candidate. Fixed
capacity, USB and Nest observation tools likewise need their unchanged private
input closures; publishing them grants no execution or device authorization.

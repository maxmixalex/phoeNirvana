# Optional Ndless startup integration

This module prepares one explicitly selected upstream resource and activates the
edition-specific 6.4 binding once, after the ordinary first-UI services return. It does
not invoke the Ndless installer or change the original boot chain. Whole-system
qualification is separate from the component tests described below.

## Selected upstream

The supported input is `ndless_resources.tns` from
[Ndless r2023](https://github.com/ndless-nspire/Ndless/releases/tag/r2023), commit
`c659d1691295dd5db79ab171fff680638ca6a4bf`, for the 6.4.0.74 CAS and non-CAS bindings.
The resource is 206,320 bytes, SHA-256
`31fe073d9af63dd25006d0e638b5160c6099d2895bff1fc03b8c10b175733919`.
The authorized local R8 runtime already contains these exact upstream bytes.
The builder verifies the complete embedded resource and the existing guarded
adapter before applying the new gate. No resource binary is added to this
source repository. Upstream licensing is retained: the runtime files generally
use MPL 1.1, with the individual file notices controlling SDK and other files.

## Resource selection and disabling

For the boot record `main`, copy `optional/ndless/ndless_resources.tns` from
the private package to `boot/main/ndless/` under the launcher directory.
The version-2 read capability uses the selected record folder. Operation 9 accepts only reads
of that basename and exact size; it accepts no caller-supplied path, listing,
source mutation, or additional file. Older authority records do not grant it.

During ordinary inbound preparation, the whole source is checked before any
guest mutation. The file is copied to the guest documents root's `ndless`
directory through the existing recoverable publisher and a 1 KiB shared buffer.
Identical content causes no resource writes. Guest `ndless.cfg.tns`, `startup`,
and unrelated files are untouched. Startup programs are never imported from the
original system. A directory conflict, absent or different resource, or failed
admission leaves the extension disabled; an old guest copy does not activate it.

To enter the guest without Ndless or its startup programs, move or rename the
original-system `boot/main/ndless/ndless_resources.tns` before launching. This
also disables the old lazy application entry. Guest configuration and startup
programs remain in place. A partial unowned staging file is retained rather than
silently adopted; it may require inspection before another resource copy.

## Activation and startup semantics

The normal first-UI callback retains the original initializer and notices, then
activates only a verified `READY` resource with no active Nest operation or
namespace lease. Static target call ordering places this callback after the
original Welcome dialog; a fresh ordinary boot still needs runtime validation.
The existing CM adapter calls the upstream third-party-loader entry with
`argv[0] = "L"`. The new code does not recreate the installer or change its
hardware checks.

The r2023 [`plh_startup()`](https://github.com/ndless-nspire/Ndless/blob/c659d1691295dd5db79ab171fff680638ca6a4bf/ndless/src/resources/ploaderhook.c)
scans the guest `ndless/startup` recursively in per-directory `strcmp` order.
It runs synchronously during upstream initialization; `nl_isstartup()` is true
for that scan. The project phase latch permits one activation per guest boot.
Resource synchronization, browser use, and ordinary sleep/wake do not activate
it again. Upstream's Esc skip remains unchanged. The r2023
[`file_each.c`](https://github.com/ndless-nspire/Ndless/blob/c659d1691295dd5db79ab171fff680638ca6a4bf/ndless-sdk/libndls/file_each.c)
source does not update its accumulated filename-byte count while scanning. Its
traversal limits are not treated as a validated safety bound; this source finding
has not been mapped to the selected resource binary. Startup loader failures are
not aggregated by upstream, and arbitrary native programs have neither isolation
nor a runtime timeout.

Before activation, an optional-file refusal permits ordinary guest use. Once
upstream initialization has begun, its global changes have no general rollback.
A reported initialization failure therefore uses the existing terminal storage
stop and is never retried. This is not a promise of transparent recovery from a
failing or hanging third-party startup program.

## Bounded verification

`test_ndless_sync.py` checks ordinary copy, identical-content suppression,
configuration preservation, prepublication failures, and durable-media recovery
with the real project publisher under sanitizers. `test_nest.py` includes the
fixed resource route and authority rejection. `verify_si34_native_app.py` and
the Home fixtures in `verify_nest_documents_order.py` execute compiled project
ARM code with explicit original-service and initializer fixtures. These tests
do not execute upstream startup applications or establish real-device safety.

The integration keeps the existing 32 KiB Nest reservation and shared 1 KiB
buffer. It adds no permanent 206 KiB resource copy. The resident, gateway,
Launcher handoff and Nest module must all be rebuilt as the paired version-2
authority candidate; an old resident or Launcher cannot be substituted.

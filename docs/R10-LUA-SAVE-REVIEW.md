# R10 Lua save review: blocker remains

Date: 2026-12-13 (Asia/Shanghai). Reviewed source commit:
`99af3a040730380b6e79848d55942f43a89dbff4`.

This is a bounded source/API review, **not a repair, new reproduction, model
qualification, or physical-device result**. Lua state omission after an internal
serialization error remains a software blocker for SI-5.

## Current publication boundary

`src/save_service/cm24_save_publish.c` calls `pn34_original_save` on its reserved
temporary file, restores the previous modified flag, and rejects the result only
when `serializer_status != 1` or `native_error_bits != 0`. Its successful
publication path subsequently clears the modified flag. The existing error
sources in `cm24_save_publish.h` describe archive, XML, page, initialization,
content, and ownership failures; none reports the Lua table serializer result.

`src/compat/cm24_save_guard.c` checks writer content and actual archive/FILE
results. `src/save_service/pn_save_replace.c` verifies byte fingerprints and
coordinates recoverable replacement. These checks do not establish application
state completeness when the native writer has already omitted ScriptApp state
and returns success.

The known failure in `R8-LUA-SAVE-BLOCKER.md` is explicitly historical
runtime321c/model7c5b r7: `on.save` returned a table successfully, the later internal
serializer reported ERRMEM, and the outer writer published a file without that
state. This review did not reproduce that workload on R10. It establishes that
the current reviewed coordinator still has no corresponding failure input.

## Supported API check and limitations

The official TI API documents `on.save()` as returning a table needed by
`on.restore(state)`. The latter runs only when state was saved. The documented
`platform.registerErrorHandler` controls script error reporting; its contract
does not provide a document-publication veto or promise to propagate an internal
serialization failure to the outer writer. This bounded check does not claim
that every possible native interface has been exhausted.

Comparing old and new document structure could conservatively reject some lost
state, but it cannot distinguish all legitimate state removal or cover first
saves and newly added script pages. No such incomplete heuristic was added or
counted as a fix. Releasing RAM or testing small states likewise does not repair
the missing error propagation.

## Preserved stop boundary

The retained historical record names the stopped action as
`Lua serializer/protected-call error-handling hook repair`, with the reason
`possible cybersecurity risk`. It gives no more detailed reason. This review
did not restore rejected source, propose or implement an equivalent hook,
compile that repair, or retry it through another execution channel.

No product code was changed for this review. The blocker remains open; no
reduction of the physical-device admission requirement follows from this file.

## Sources

- Privately retained Lua blocker record; no private recovery link is published.
- [TI on.save API](https://education.ti.com/html/eguides/nspire/EG_Nspire/EN/content/eg_lua/m_libraries/eventhandlinglib/save.HTML)
- [TI on.restore API](https://education.ti.com/html/eguides/nspire/EG_Nspire/EN/content/eg_lua/m_libraries/eventhandlinglib/restore.HTML)
- [TI error-handler API](https://education.ti.com/html/eguides/nspire/eg_nspire/en/content/eg_lua/m_libraries/platformlib/registererrorhandler.HTML)

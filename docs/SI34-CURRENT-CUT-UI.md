# Current cold-cut ordinary UI continuation

`tools/si34_current_cut_ui.py` is a separate, bounded recovery experiment.
It does not turn a reset result into an ordinary v3 endpoint or grant SI5,
strict reopen, file preservation or hardware qualification.

The initial parent is the original read-only cold-cut addendum. Before planning,
the tool recomputes that addendum using the unchanged exact Save wrapper and
read-only observer, including passive equality control, actual cut boundary,
complete cold SNP/NAND/delta and all five scheduler callbacks. The original
failure remains a failure, and the addendum remains `passed=false`.

The first input is exactly the cold final pair, never the interrupted pair.
Later parents must have this tool's own result schema. Every link is pinned,
checked against the same anchor, and revalidated against its actual plan,
complete phase capture and final pair. An unknown field, altered action,
refused parent, mismatched media or changed tool is rejected. The ancestry is
bounded to 32 segments. This deliberately requires retained exact inputs.

Default operation produces a request only. `--execute` is explicit, requires a
new output directory, copies the parent NAND to an independent immutable inode,
and reuses the existing Save segment executor. Its 2200 MiB initial and 1050 MiB
running disk floors, RSS limit and wall deadline remain intact. The executor
checks the 2200 MiB floor again after the input copy. No model code changes.

```sh
python tools/si34_current_cut_ui.py \
  --anchor /absolute/cold-readonly-addendum.json \
  --ui /absolute/ordinary-input.json \
  --output /absolute/new-review-directory
```

For a subsequent segment add `--parent /absolute/previous/RESULT.json`.
Use a fresh output path for the reviewed execution with `--execute`.

The UI JSON requires `seconds` (1–90) and `usb_protocol` (`native` or `nnse`).
Optional fields are `wall_seconds` (1–360), `rss_mib` (256–768), `keys`, `touch`,
`vbus`, and `watch_pc`. Input times are microseconds. Keys are
`[time,row,col,down]`; touch is `[time,x,y,contact,down]` with normalized positions;
VBUS is `[time,present]` and must occupy a separate segment. Passive PC watches
are bounded and their capture must not truncate. There is no USB file queue in
this revision: send/get fields and all other unknown fields are rejected.
There is no reset, payload, entry/PC override, register edit or SNP rewrite.

Only a complete `guest-time-limit` segment may produce a clean child. Requested
keys/touch/VBUS must match completed observations, both reset counts must remain
zero, and full final CPU, RAM/SRAM, Boot bytes, media, cumulative delta and device
suffix must pass the existing parser. After a snapshot resume the exact model
initializes the `resumed-core` scheduler callbacks; that profile is checked
explicitly, not normalized into the cold frontend profile. Frames, console,
trace, NAND audit and phase exports remain linked to their actual segment.

The tool never asserts that a visible screen is Home or that strict open ran.
Those require observed ordinary Launcher execution and a separate observer
bound to the current resident ELF and late Boot/Nest receipts. File semantics
remain pending even after a clean UI continuation. This revision has synthetic
admission tests and a real-input plan-only check; no recovery model run has
been performed by it.

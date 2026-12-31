<!--
  SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Eagle-Eyes eBPF, Theme and Render Audit

> Audit date: 2026-12-31 (night-cybermaster-2). Verified against the
> tree at `37150c3` with the fixes named below. Every number here was
> recomputed for this record; the scripts that produced them are
> named beside the figures. Re-verified against `a408a9d` the same
> day; the one finding of that pass is section 8.

## 1. The questions and the verdicts

| Question | Verdict |
|----------|---------|
| Should eagle-eyes use eBPF for its data? | It already does for every byte it counts; nothing to move |
| Do the themes match their sources? | Yes: six of six brand colors byte-identical to zenictra |
| Does the frame adapt to a resize without blinking? | It adapts in one 50 ms wake; one blank window existed on the reset and is fixed (`7ab9d51`) |
| Does the footer engraving follow the theme? | Yes; its pin held no teeth on a Mono host and now does (section 8) |
| Is OKLab the default color pipeline? | Yes at TrueColor; the 256-color tier keeps legacy bytes by contract (section 5) |
| Can session history survive an accidental exit? | Not within the architecture: rejected structurally, left undone (section 6) |
| Is kernel 7.5 out for the frontier leg? | No: 7.4 is the newest mainline, and the leg is pinned to it (section 7) |

## 2. The eBPF data path

Eagle-eyes reads its consumption data from eBPF and from nothing
else. `Observer::attach` (`src/ebpf/loader.rs`) loads the embedded
observer object and hooks two `cgroup_skb` programs at the cgroup
root; per packet each one runs a fixed, tiny sequence
(`ebpf/src/main.rs`, `observe_egress` and `observe_ingress`):

1. `bpf_skb_cgroup_id` names the owning cgroup.
2. One LRU map lookup finds that cgroup's counter (inserted on first
   sight; a full map loses the COUNT, never the packet).
3. A relaxed `fetch_add` adds the packet's bytes and count.
4. `bpf_get_socket_cookie` plus one more lookup and add attribute
   the same bytes to the socket, for the deep view.

No payload is parsed and no packet is delayed. The counters are
monotonic `u64` values in kernel memory; userspace reads the maps at
the frame cadence and folds wrap-coherent deltas into the session
(`render/session.rs`). The parts that are not eBPF are the parts that
cannot be:

| Data | Source | Why not eBPF |
|------|--------|--------------|
| Per-cgroup bytes and packets | eBPF LRU maps | The measurement itself |
| Per-socket bytes | eBPF LRU maps, keyed by socket cookie | The measurement itself |
| cgroup to name, comm, path | procfs walk on a TTL | A name is not an event; there is nothing to hook |
| The connection tree | `/proc/net/{tcp,tcp6,udp,udp6}` | The kernel's own socket table, read, not inferred |

The only precision limit is in the last row: a connection opened and
closed inside one frame interval never appears in the tree. Its
bytes are still counted exactly by the per-cgroup counters, so no
total is ever wrong; only a short-lived connection's row can be
missing from a descriptive tree. Catching it would need tracing
probes on the TCP state machine, a second attach family with its own
kernel-version surface, for a display row. Not worth it, and not
done.

## 3. The theme catalog against zenictra

The catalog (`src/output/theme.rs`) carries the owner's whitelist
six and nothing else. Each brand color was compared with
`AdcTheme::pair()` in zenictra at `2a1c746`:

| Theme | zyntralium brand | zenictra pair start | Match |
|-------|------------------|---------------------|-------|
| oQs | `#A855F7` | `#a855f7` | byte-identical |
| z_cyber_blade | `#00C8FF` | `#00c8ff` | byte-identical |
| codename_storm | `#9400D3` | `#9400D3` | byte-identical |
| laser | `#FF0048` | `#ff0048` | byte-identical |
| carbon | `#D6D6D6` | `#D6D6D6` | byte-identical |
| aurora_borealis | `#92FF00` | `#92FF00` | byte-identical |

The 256-color indices were recomputed independently of the Rust pin
(a second implementation, nearest xterm cube cell by squared RGB
distance over all 30 table rows):

- Every brand and ok index is the nearest cube cell (12 of 12 rows).
- No theme repeats a 16-color SGR across its slots (6 of 6 distinct).
- Seven rows are not the nearest cell, each by a documented contract
  in the table's own comments: the default's warn and hot (the
  pre-theme constants, kept byte-identical), the grey slot on the
  uniform neutral ramp (three themes), carbon's silver on the white
  corner, and carbon's grey on the same neutral ramp.

The retired names survive only as provenance in comments and frozen
records ("the renamed netrunner"); no live path, flag, doc or test
names a theme outside the six.

## 4. The render engine on a resize

The frame is height-adaptive end to end: the footer is pinned to the
bottom, the baseline panel docks against it, the ranked table takes
every row that remains, and blank padding absorbs only the middle.
The monitor loop wakes every 50 ms and re-renders on the first wake
after the terminal geometry changes, so a resize is answered well
inside one frame interval.

The diff engine (`src/terminal/diff.rs`) is the cosmostrix
adaptation: a shadow of the previous frame, an idle path that emits
zero bytes, one `write(2)` per frame, and a byte-exact choice between
sparse and sequential emission.

**One defect was real and is fixed (`7ab9d51`).** A true reset (the
first frame, every width change) erased the screen before rewriting
it. The emission is one `write`, but a pty delivers it to the
terminal in reads of its own size; a read boundary caught right
after the erase showed an empty screen until the rows arrived. The
reset now writes every row first (each overwriting the old row) and
erases below the frame last. The pin replays the reset stream with
the cut at every byte position and asserts that a row which is
content before and after the frame is never blank in between; against
the old order it reports `blank window at read cut 6: 0 row(s) shown
mid-flight`, and a mutation that restores the old order fails five of
its seven cases.

## 5. The color pipeline

At TrueColor the border and every horizontal line sweep in OKLab
(`src/output/chroma.rs`: polar chroma interpolation with a
hue-preserving gamut map), and the dark anchor is the brand at 42%
OKLab lightness. The capability probe promotes a truecolor terminal
to this tier by default (`COLORTERM`, the `TERM` suffix, or a
truecolor-native terminal name).

At 256 colors the sweep is a different pipeline, on purpose: a
linear-light interpolation from an anchor made by multiplying the
encoded channels, quantized by bucket. NIGHT-improve-41 recorded the
owner's contract as "chroma first, legacy fallback": a terminal that
cannot render truecolor keeps the bytes it always rendered. This
audit measured how far the fallback sits from the default pipeline
(80 columns, six themes): 351 of 480 sweep columns (73%) land on a
different cube cell than the OKLab ramp would, and the dark anchors
differ (oQs: `#472468` shipped, `#340059` under OKLab). That is a
decision for the owner, not a defect: making the 256 tier the
quantized OKLab walk would change what every 256-color terminal
shows. It was not changed here.

## 6. Session history across a restart

The owner's case: an application has accumulated 1 GB on the board,
the monitor is closed by accident, and on restart the board reads
zero. That is exactly what the architecture prescribes. The observer
object is loaded per run and dropped on exit, so the kernel frees its
maps (`docs/STABILITY.md`, the per-cgroup observer counters row:
"unpinned, freed at detach"), and the session totals live only in the
monitor process. `docs/RESEARCH_TOOLCHAIN_AND_MONITORING.md` section
2.5 rejects history, persistence and daemon mode structurally: they
violate the one-shot principle and the fail-safe detach contract,
under which nothing the monitor created outlives the monitor.

A design that would work exists, and is recorded so the owner can
choose knowingly rather than re-derive it: pin the observer's maps on
bpffs and reuse them on the next run, while the programs still attach
per run and detach on exit, so nothing counts while nobody watches.
The counters would then carry across restarts within one boot.

- It breaks the fail-safe detach contract: a kernel object named by
  the monitor survives it, and a cleanup path (a reset flag, the
  recover lane) becomes mandatory.
- Encryption does not apply where the data would live. The kernel
  must read a counter to increment it; what protects kernel memory
  is privilege (a map needs `CAP_BPF`, and the pin inherits the
  owner's file mode), not a cipher. Encryption would only mean
  something for a file outside the kernel, which the one-shot
  architecture rules out first.
- It cannot cross a reboot: bpffs is volatile, and cgroup ids are
  not stable across boots anyway.

Per the owner's rule for this task, skip rather than bend the
philosophy: nothing was implemented.

## 7. Kernel 7.5

kernel.org's release list on 2026-12-31 names 7.4 as the latest
stable and the mainline (released 2026-12-20), with 7.3.11 as the
current stable patch; the highest tag in torvalds/linux is `v7.4`.
Kernel 7.5 is not released. The supermassive e2e matrix already
boots the mainline leg anchored to the v7.4 family
(`.github/workflows/supermassive-e2e.yml`, landed in `e373e74`) and
walks onto each 7.4.x as it ships; the frontier leg stays on 7.4.

## 8. The footer engraving's pin (re-verification)

The signature line — `v<version> (<commit>) by <identity>`, the
bottom row of every frame — is painted per frame in the active
theme's brand tier (`signature_footer_into`, `src/output/mod.rs`):
the text is materialized once and the paint is composed on every
call, so a `t` cycle repaints it with the frame. That fix was
already in the tree. Its pin was not holding.

`signature_stamp_paint_follows_the_active_theme` compared the stamp
with the brand escape at the AMBIENT depth. On a host without a
color terminal (a CI runner is one) the probe answers Mono, and at
Mono every theme paints an empty string. Both sides of the pin were
empty for every theme, so the pin passed with the paint deliberately
frozen to the default's purple: the owner's original defect,
reproduced in the working tree, left the pin green.

The seam is `signature_footer_into_at(out, cap)`: the same three
`&'static str` pushes at a named depth, with `signature_footer_into`
now the ambient wrapper around it (the shipped bytes are unchanged).
The pin holds all four depths explicitly and, at every color-capable
one, asserts that the two themes' stamps differ. Against the correct
code it passes; with `theme::active()` replaced by `Theme::Oqs`
inside the seam it fails at TrueColor, naming the purple the cycled
stamp leads with. The blank-window pins of section 4 were put
through the same test: with the reset's erase moved back ahead of
its rewrite, two of them fail, each naming read cut 6.

<!-- ZYNTRALIUM-DISCLAIMER -->
<!--
  Documentation Disclaimer — read before relying on any data point.

  This document may contain stale data, hardcoded counts, or outdated
  file paths and symbol names. Maintainers update source code but may
  forget to sync every doc — perfect sync across every .md file is a
  known maintenance burden with diminishing returns.

  Source code (`src/**/*.rs`, `ebpf/src/**/*.rs`) is the single source of
  truth. Always cross-check against the actual source files before
  relying on any specific number (target count, LOC, rate bound),
  file path, function name, or config key.

  If you find a discrepancy, please open a PR — the doc is wrong, not
  the source.
-->

<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# zyntralium Brand Guidelines

This document defines the visual identity and communication standards for the zyntralium project. It ensures consistent branding across all touchpoints — from the GitHub repository to the CLI output and documentation.

---

## 1. Brand Identity

**zyntralium** is a serious Linux bandwidth control system for process-aware monitoring, shaping, and validation. The brand reflects:

- **Technical Precision** — enforced by a pure eBPF datapath on cgroup v2
- **Reliability** — robust per-process network behavior control
- **Professionalism** — clean CLI, detailed diagnostics, and thorough validation
- **Clarity** — clean CLI output, box-mode monitoring (`eagle-eyes`)

---

## 2. Brand Color

**zyntralium brand purple: `#A855F7` (RGB 168, 85, 247)** — the cosmostrix
branding color format, shared across the owner's projects.

The color is rendered in whatever depth the terminal actually supports
(capability-aware, ported from the cosmostrix output contract):

| Capability | Detection | Encoding |
|---|---|---|
| TrueColor | `COLORTERM=truecolor/24bit`, `TERM` contains `-direct`/`-truecolor`, or truecolor-native terminal names (alacritty, kitty, ghostty, wezterm, foot, contour) | `ESC[38;2;168;85;247m` |
| 256-color | `TERM` contains `256color` | `ESC[38;5;135m` (closest xterm-256 cube match) |
| 16-color | `TERM` set but unrecognized | `ESC[35m` (magenta) |
| Mono | `--no-color`, `NO_COLOR`, `CLICOLOR=0`, or not a TTY (unless `CLICOLOR_FORCE=1`) | plain text |

`--no-color` is the flag form of the NO_COLOR=1 contract
(night-critical-estate, superseding the NIGHT-hunt-5 removal): every
surface renders mono on every terminal, exactly as the environment
variable makes it. It shares `--color-mode`'s one order law —
whichever of the two the command line names last governs — so there
is no hidden precedence between the two color controls.

Source of truth: `src/output/mod.rs` (`BRAND_PURPLE_RGB`, `brand_open()`).

Usage surfaces:

- `-V` / `--version` header (name + version + description) — regular weight
- `--help` banner and section headings — bold (single-tier help surface,
  NIGHT-improve-3: the former --help-all reference merged into --help);
  command group headings carry the same bold purple (NIGHT-improve-5:
  strict / limit / block / unstrict / monitor / system). The reference's
  GRAMMAR renders calm grey (NIGHT-hunt-35/39, the owner's tier law):
  every command synopsis whole-line, every option spelling token-wise
  (table columns and inline prose, the flag_row law), and — the hunt-39
  peak extension, owner approved — every target-form token (the
  `<process_name>` / `<cgroup_id>` / `<a>::<b>::<c>` placeholder shapes,
  the `cg:<cgroup_id>` prefix, the `docker://` and `k8s://` URI forms,
  the target_row law). Runnable examples stay status green; concrete
  examples and prose stay default
- clap error rendering — headers and Usage in bold purple via
  `clap_styles()` (`src/cli/styles.rs`); error labels bold red. Since
  the hunt-39 peak extension the suggestion CANDIDATES (a similar
  argument's / subcommand's spelling, the redirect successors) ride
  the grammar grey tier, the typed mistake keeps the invalid yellow,
  and the canonical `For more information, try '--help'.` footer
  composes its `--help` spelling grey (the ux bridge)
- `status` / `eagle-eyes` / `recover` / `list-apps` banners — bold
  (NIGHT-dinner-23 closed the gap where recover's banner rendered
  plain while this list had always named it bold; the recover report
  also joined the diagnostic family's verdict contract — State words
  in the bold semantic tier, orphan findings in warn, affirmative
  Result values in status green, partial-failure results in warn,
  quoted commands in suggestion white)
- `--check-update` report banner — bold

Status colors use the same capability tiers (owner color contract,
NIGHT-hunt-5 — cosmostrix S-master-HUNT-5 lineage):

| Semantic | RGB | Used for |
|---|---|---|
| Brand purple | `#A855F7` | banners, section headings, Usage headers |
| Status green | `#50FA7B` | affirmative doctor verdicts (YES, SUPPORTED), up-to-date |
| Error red | `#FF5A5A` | `error:` labels and error bodies |
| Warning yellow | `#FFEB3C` | `!` warning labels, warnings, update-available |
| Suggestion white | `#DCEBFF` | the status-frame contracts that wrap runnable commands directly (display.rs stale lines, recover.rs action lines) — content, not grammar |
| Grammar grey | `#8B8B8B` | help synopses, option spellings, and target-form tokens (flag_row / target_row); error-lane suggestion candidates, redirect successors, and the footer's `--help` (clap valid, hunt-39 peak law); passive `tip:` / `hint:` advice on the labeled error lane since NIGHT-improve-73 — one advisory tier on both the clap and ux error surfaces |

All styled output degrades to plain text when piped so ANSI codes never
leak into scripts, logs, or JSON consumers. Every user-facing print goes
through the broken-pipe-safe macros (`println_safe!` / `eprintln_safe!` /
`eprint_safe!`)
so piping into a short reader (`zyntralium --help | head -2`) truncates
cleanly instead of panicking with exit 101. One color law governs every
surface since NIGHT-improve-73: `--color-mode` (and the env ladder)
answers for the clap error render too — Mono strips the clap render to
plain text, Color16 swaps the palette mapping in, and the colored rungs
emit clap's ANSI bytes unchanged.

Exit-code contract: clap usage errors exit 2; runtime failures exit 1.

### 2.1. Monitor layout (NIGHT-hunt-7)

The `eagle-eyes` monitor renders "boring but elegant flagship"
(owner contract): one bold-purple title bar filled to the full frame
width, regular-purple column headers, thin separators, right-aligned
numerics, and no per-cell noise (values are never packed as
`89 (1.2 MB)` — that is what the RATE column is for).

- Title bar: `╭──…── zyntralium eagle-eyes ──…──╮`, bold purple —
  the frame's TOP border (NIGHT-boost-20): rounded corners
  connecting to the bar's own fill; identity only, the fill owning
  both corners since NIGHT-engrave-3 retired the top-right key
  hint (the legend lives in the footer's status line alone).
  NIGHT-engrave-12: the title rides the MIDDLE of the bar — the
  former fixed `╭───` prefix (one trailing space) hugged it to the
  top-left; the
  leftover columns now flank it as two balanced dash runs around
  one gutter each side (the floor left, the remainder right, the
  `{:^}` convention). NIGHT-engrave-11: at the sweep-capable depths
  the bar's furniture (corner, flank fills, corner) sweeps the
  frame's wave ACROSS the columns while the core label stays flat
  bold brand — identity never dims; the flat rungs keep the flat
  bytes.
- Column headers: `top process  download  upload  total  retrans`,
  regular purple (NIGHT-engrave-1: lowercase, the owner's exact
  titles). NIGHT-engrave-4: the `top process` title spans the whole
  identity region (rank cell + gap + label column) so it starts at
  the frame's canonical text column — the same line every footer and
  note row starts on — and the numeric titles close at the
  two-column right gutter, the mirror of the left: the table's
  figures end two columns before the right rail on BOTH edges,
  symmetric air (the owner's border-gap audit).
  night-cybermaster-4 option A: the numeric titles ride CENTERED
  over their cells (every cell at least two columns wider than its
  title, so no two titles collide — the right-aligned shape read
  `upload retrans` as one phrase), and `retrans` sits right of
  `total` — the rate pair, the session figure, the quality figure.
- Frame borders (NIGHT-boost-20; margins NIGHT-engrave-8; the
  horizontal masterclass NIGHT-engrave-11): gradient side rails
  and a closing floor row that sweeps the same wave across the
  columns — the active theme's brand color sweeping dark-bright-dark
  down the frame AND across its horizontals (the cosmostrix
  msg-border BD-02 triangle-wave contract, the floor's bright
  foundation re-expressed as the sweep's glowing center: dark
  corners, one continuous wave on all four edges). The box sits ONE column inside the
  terminal on each side — both rails exactly one column from the
  edges, the final terminal column never painted (terminal physics:
  a row that paints the last column leaves the cursor pending-wrap,
  where the trailing erase-to-EOL eats the right rail on some
  terminals) — so the frame renders identically everywhere.
- Rows and totals: terminal default color — the purple frame carries
  the brand so data stays maximally readable.
- The layout re-probes width AND height every frame (TIOCGWINSZ), so
  resizing the terminal adapts on the next refresh: columns degrade
  (RATE first), labels truncate with an ellipsis, and the
  row count follows the height (NIGHT-boost-1: no --limit, no cap —
  the window IS the budget) so frames never scroll.
- Refresh cadence: `--interval` (1s..60s, default 1s — realtime
  precision); the RATE column divides deltas by exactly that interval.
- Eagle-eyes detail (NIGHT-hunt-8; the two-level tree of
  NIGHT-boost-21): multi-tenant cgroups carry a
  `+N` process suffix — `cg:73386 (alacritty +3)` — and up to four
  detail lines naming the socket-holding processes inside. A
  one-socket process renders inline:
  `└ curl (4242) → 142.250.191.78:443`; a multi-socket process
  expands its endpoints as indented children under a count-carrying
  header: `└ firefox (4242) 3 sockets:` with `├`/`└` endpoint
  children (two shown in the ranked table, all of them in the focus
  view). Endpoints name their protocol
  (`tcp 142.250.185.78:443`, `udp 8.8.8.8:53` — every proto since
  night-improve-61), busy sockets flagged `[busy]`; remaining
  holders collapse into `+N more socket-holding processes`. Detail
  lines count against the height budget so frames never scroll.
- Footer block (NIGHT-engrave-4, the owner's dashboard rebuild; the
  NIGHT-engrave-6 speed pair seated below the story row): the
  bottom block reads in the owner's exact line order — `top consumer
  is curl` (the name brand purple, the engrave-1 contract: the one
  living thing in the grey block), `478 packets + 1 cgroups` (grey,
  session horizon), `total usage internet in 1h:20s = 10.2 GB` (grey,
  SI decimal — the same ladder every byte figure rides),
  `peak arrival dl | ul = 20.2 GB/s | 1.0 GB/s` and `avg arrival dl |
  ul = 10.2 GB/s | 1.1 MB/s` (grey — the session speed pair: the peak
  and the average per direction, arrival-labeled since
  night-private-research-7 — pre-verdict figures, so a peak above the
  policy is the demand the limit absorbed; same watched scope and
  same clock as the total row above them, honest `0 B/s` zeroes at
  rest),
  `limit target with 'sudo zyntralium ss curl 100kb'` (grey prefix,
  the quoted command in the ACTIVE theme's brand tier since
  NIGHT-engrave-7 — purple under oQs, the theme's own accent
  under itself: the frame's two living accents, the consumer's name
  and the command to act on it), the status line, and the build stamp
  (purple). Purple grid and stamp, brand-tier consumer name and
  command, grey everything else: subordinate information
  dimmer than the data it annotates, actionable accents brighter.

#### 2.1.1. The report-table family (NIGHT-engrave-5)

The eagle-eyes table style is the ONE table style: `sudo zyntralium
status` and `zyntralium list-apps` (the REPORT surfaces — command
output that is a table) answer to the same contract the monitor's
table carries, in the surface classes below. The owner's audit
caught status as the last uppercase holdout: `CGROUP / DOWNLOAD /
UPLOAD / ALLOWED / DROPPED` over a plain hyphen separator; both
report tables now render the monitor's exact family.

- Title bar: `╭──…── zyntralium status ──…──╮` /
  `╭──…── zyntralium list-apps ──…──╮` — the flagship title bar (the
  title centered per NIGHT-engrave-12), spanning the table's own
  width (the status branch frames — clean, stale pins — span the
  terminal width: no table to size to). Since
  NIGHT-private-research-3 the
  content stacks directly under it: the report surfaces carry zero
  blank filler lines (the engrave-5 breathing gap retired by the
  owner's compact-and-simple directive; the live monitor's frame
  chrome keeps its own spacing — it is a different surface class).
- Column headers: lowercase, regular purple (`cgroup download
  upload allowed dropped`; `process procs sockets cgroup id uid`).
- Grid: the monitor's own purple grid (render/footer.rs
  `grid_line`, one border family across every zyntralium table),
  full-width and flush with the left edge — the `|---` shape.
- Data rows: status green (the eagle table's calm tier) — every
  status row is a live enforced limit, the affirmative state.
- Prose lines: grey, lowercase (`watchdog: 30s remaining`,
  `active limits: N dl, N ul`, the list-apps census line); warn
  yellow for the expired-watchdog verdict and the stale-pins
  finding; suggestion white for the quoted recovery command. The
  branch frames carry the same chrome: title, gap, story, gap,
  stamp.
- Verdict VALUES keep their case (BLOCKED, the `--print-json`
  watchdog states) — titles are furniture, verdicts are states.

Surface classes (the style map): flagship frames (eagle-eyes,
status) and the discovery table (list-apps) carry the eagle table
contract above; the signature stamp belongs to the flagship pair
(NIGHT-boost-5's original list). Action prose — the enforcement
verbs' stderr confirmations — keeps sentence case (an action log,
not a report). The reference surfaces (help, doctor, errors) keep
their own established idioms (the "━━━" banner family and the
labeled error renderer).

### 2.2. Monitor themes (NIGHT-boost-18, improve-27; NIGHT-engrave-7)

**Background contract (NIGHT-boost-26, live since NIGHT-boost-32)**:
the frame's BACKGROUND follows the TERMINAL, never the builtin
palettes — a grey-themed terminal renders a grey eagle-eyes frame,
a dark one a dark frame. At monitor open the terminal is asked for
its background (the standard OSC 11 query, a 100 ms bounded ask)
and every frame row paints that exact triple at TrueColor depth
(the nearest xterm-cube cell at 256). The follow is LIVE
(NIGHT-boost-32): the monitor re-asks every couple of seconds and
absorbs the answer from its input drain — zero blocking, so a
mid-session background change (alacritty's live config reload) is
followed within one ask instead of freezing the open-time color,
and a slow SSH answer costs no stall. Only the grid lines, data,
and info keep the theme's FOREGROUND vocabulary — the table above
governs glyphs, not the canvas they sit on. Terminals that do not
answer (or the shallow 16-color/Mono depths) render exactly as
before: no background escape, the terminal's own default showing
through.

The eagle-eyes monitor cycles six palettes with `t` (forward,
modulo wraparound — the uppercase `T` twin was retired by
NIGHT-engrave-2 at the owner's "better only simple 't'" call).
Themes are SCOPED to the live monitor: nothing outside the
alt-screen key handler ever writes the theme state, so every other
surface (help, errors, status, list-apps) always renders the default
and the CLI's byte output is unchanged. The default is `oQs` —
netrunner until night-cybermaster-2 renamed it at the owner's
whitelist call — whose encodings are byte-identical to the constants
the color layer carried before themes existed.

Cycle order and palettes (source of truth:
`src/output/theme.rs`, the `slot!` table):

| # | Theme | Brand | Ok | Warn | Hot | Grey |
|---|---|---|---|---|---|---|
| 1 | `oQs` (default) | `#A855F7` | `#50FA7B` | `#FFEB3C` | `#FF3B30` | `#8B8B8B` |
| 2 | `z_cyber_blade` | `#00C8FF` | `#00FFAA` | `#FFC850` | `#FF3333` | `#6B7A8F` |
| 3 | `codename_storm` | `#9400D3` | `#48F08C` | `#FFC442` | `#FF2A55` | `#9484A8` |
| 4 | `laser` | `#FF0048` | `#00E676` | `#FFEA00` | `#DC143C` | `#8B8B8B` |
| 5 | `carbon` | `#D6D6D6` | `#AAFFB2` | `#F5C518` | `#FF4D4D` | `#9E9E9E` |
| 6 | `aurora_borealis` | `#92FF00` | `#00E676` | `#FFD65A` | `#FF5296` | `#9484A8` |

night-cybermaster-2 re-cut the catalog to the owner's whitelist
six (the retired eleven — night_cyber, forest, spaceflight,
atomic, cafe, server, moonlight, hacker, depth_sea, curiosity —
live on in git history, never in the table). `oQs` is the estate's
own brand purple. `z_cyber_blade` is the sci-fi fusion the owner
named: electric blue `#00C8FF` brand x the hot red `#FF3333`
champion — the champion tier red like every theme's, since
night-cybermaster-3 retired the violet champion the owner read as
the one theme whose top consumer did not — the blue-steel grey the
cyber city always wore. `codename_storm`
ports zenictra's storm violet — CSS darkviolet `#9400D3` brand,
neon-mint status, the curiosity lineage's khaki warn and crimson
heat, violet-tinted grey. `laser` ports zenictra's measured pair —
the He-Ne line `#FF0048` (632.8 nm read at the gamut's edge) with
the deep crimson housing `#DC143C` as its champion tier.
`carbon` is unchanged — the near-mono industrial silver both
estates already shared. `aurora_borealis` ports zenictra's
measured sky — the green line `#92FF00`, an emerald status green
distinct from the brand's chartreuse, the pale-gold band, the
nitrogen fringe's pink `#FF5296` as heat, the violet fringe on
the grey subordinates.

The new seats' 256-depth fallbacks follow the same computed
contract (every index computed under the lts-9 squared-RGB metric
before it landed, never eyeballed): brand/ok on the NEAREST xterm
cube match (z_cyber_blade 45/49, codename_storm 92/84, laser
197/42, aurora_borealis 118/42), warn/hot on the visibility
precedents (the khaki rung 221 where the amber does not earn the
pure gold corner — z_cyber_blade, codename_storm, aurora_borealis
— the gold corner 220 for laser's near-pure yellow; the red
corner 196, the crimson corners 197/161, the pink corner 204),
and the 16-color picks keep the pairwise-distinct contract with
the brand on a bright rung where the identity must outrank data
(codename_storm's bright magenta 95, laser's bright red 91 with
its champion on the dark red 31, aurora_borealis's bright green
92; z_cyber_blade's cyan needs no bright escape — its champion
takes the bright red 91, no collision).

Each slot of every theme carries all three capability encodings
(TrueColor RGB, xterm-256 index, 16-color SGR) plus their bold
twins, generated by the `slot!` macro from the same numbers this
table documents — the table and the docs cannot drift apart
silently (the catalog pins hold the lockstep).

The fallback contract the table follows (the NIGHT-boost-23
masterclass audit, made COMPUTED by NIGHT-lts-9): the brand/ok
slots take the NEAREST xterm cube match by squared RGB distance
(hue must read true); warn/hot keep the visibility precedent — the
saturated corner or the family rung wins while the hue family
holds; 16-color distinctness within a theme is absolute (no two
slots share an SGR, the identity rung bright where the theme's
voice demands it); the grey slot rides the neutral grey ramp
(245 / bright black 90) in every theme — subordinate text stays
subordinate whatever the accent becomes. The xterm cube is rebuilt
inside the pin (`test/output/theme_palette_tests.rs`): every
theme's brand/ok index is graded against the nearest cube cell of
its own TrueColor RGB (parsed from the table's rendered escapes,
never duplicated literals), so the contract can never silently
rot. The audits' retired-theme corrections (forest's olive brand,
night_cyber's pure-cyan corner, atomic's saturated ok) left with
their themes at the whitelist cut; carbon's brand keeps the cube's
white corner 231 — the ONE tier-hierarchy exception, pinned with
its rationale (the metric-nearest 188 would render the 256 tier
dimmer than the theme's own 16-color white fallback). One metric,
one truth: the RGB cube metric is the documented contract and the
pin enforces exactly that.

The border gradient interpolates in LINEAR LIGHT since NIGHT-boost-23
(the exact IEC 61966-2-1 sRGB transfer, decode-blend-encode): the
naive sRGB lerp darkened perceptual midtones — the ramp banded near
the dark anchor and rushed through bright — while the gamma-correct
midpoint renders at the brightness the arithmetic claims. The
anchors (brand, the 42% dark floor) and the triangle wave (the BD-02
contract) are unchanged; only the blend between them got honest.

The capability ladder itself auto-falls-back (truecolor -> 256 cube
-> 16 palette -> mono) per terminal, and `--color-mode`
(NIGHT-boost-23, the cosmostrix contract: 0/16/8|256/24|32) forces a
depth for terminals whose environment lies about truecolor — see
USAGE.md. A cycled frame names its theme in the footer's
status line (`1s realtime - theme atomic - q quit - t theme - ↑↓ scroll - ←→ section`, the
NIGHT-engrave-2 legend) — and since NIGHT-engrave-3 that row is the
key hints' only home (the title's top-right hint retired then and
stayed retired through the engrave-4 footer rebuild); a theme
change repaints within the same 50ms wake, never
at the next refresh tick. Error red
and suggestion white are hardwired: they belong to the CLI error
surface, which never themes.

---

## 3. Name Usage

### 3.1. Correct form

The name is **always lowercase** — `zyntralium` — in every context,
the nginx/curl convention (NIGHT-dinner-21 owner mandate): prose,
titles, headings, code, CLI output, comments, commit subjects.
There is no context where a capital `Z` is correct, including the
start of a sentence.

| Context | Format |
|---|---|
| Running text / prose | zyntralium |
| Titles / headings | zyntralium |
| Code / CLI | `zyntralium` (lowercase) |

The one uppercase family that survives is identifiers, never the
name itself: the `ZYNTRALIUM_*` environment variables
(`ZYNTRALIUM_BUILD`, `ZYNTRALIUM_BINARY`, `ZYNTRALIUM_SANDBOX_CACHE`, ...),
the `<!-- ZYNTRALIUM-DISCLAIMER -->` injection marker, and the
all-caps banner comment titles heading the scripts/ gate files —
shell and identifier conventions, not brand displays.

Since NIGHT-dinner-22 the rule is machine-enforced:
`scripts/gates/check-name-case.py` (gate-keepers section 19) scans
every tracked file and path and fails the build on any casing
outside these two families — nothing is excluded from the scan.

### 3.2. Incorrect forms

- A capitalized first letter, or any internal capital, in any
  context (every letter of the name is lowercase, even at the start
  of a sentence — machine-enforced, see 3.1)
- ~~Oxy~~ (legacy name, do not use for new mentions)
- ~~zyntraliumX~~ (derivative form)

### 3.3. The architecture and engine name — oQs-ZADC

The architecture and engine name is **oQs-ZADC** — **Zenlysium
Adaptive Dynamic Curiosity** — one name over the named surfaces of
the same lineage (NIGHT-improve-68 named the engine,
NIGHT-improve-17 the architecture; night-cybermaster-1 unified the
family under the one brand): **the oQs-ZADC architecture** (the
body: pure eBPF, one hooking layer, no daemon), **the oQs-ZADC
engine** (the heart: the limiter's six-layer verdict path, defined
canonically in [INNOVATIONS.md](INNOVATIONS.md)), **the oQs-ZADC
render engine** (the cosmostrix diff-renderer lineage,
`src/terminal/diff.rs`), **the oQs-ZADC chroma engine** (the OKLab
color core, `src/output/chroma.rs`), and **the oQs-ZADC arc** (the
whole stack's banner, [OQS_ZADC_ARC.md](OQS_ZADC_ARC.md)). The
brand spelling is exact in every context — prose, titles, headings,
comments: `oQs-ZADC`, lowercase `o`, capital `Qs`, one hyphen,
capital `ZADC` — and the surface word after it is lowercase in
running prose ("the oQs-ZADC architecture eliminates..."), exactly
like the README tagline carries it ("oQs-ZADC counts every byte
that leaves the estate").

| Context | Format |
|---|---|
| Running text / prose | the oQs-ZADC engine / the oQs-ZADC render engine / the oQs-ZADC architecture / the oQs-ZADC arc |
| Sentence or heading start | The oQs-ZADC... / oQs-ZADC counts... |
| Identifiers | `OQS_ZADC_*` (filenames — e.g. `docs/OQS_ZADC_ARCHITECTURE.md`), `cosmic_dragon_engine` / `chroma_dragon_engine` (the cosmostrix module paths, verbatim foreign names) |

Never renamed, never re-cased — verbatim by nature (the audit
leaves them exactly as their owners wrote them):

- the GPG signing identities `rezky_nightky (oxyzenQ)
  <oxyzenQ@proton.me>` (the primary UID) and `Rezky Cahya Sahputra
  (cosmic dragon) <130107241+oxyzenQ@users.noreply.github.com>` (the
  aka UID) — real-world key data, verbatim
- cosmostrix's own artifacts quoted verbatim: the workflow name
  "Cosmic oQs Guard - Release", the engine module paths
  (`cosmic_dragon_engine`, `chroma_dragon_engine`, and the
  `docs/THREE_DRAGON_ENGINES.md` lineage), the retired zyntralium
  `-V` literal `Architecture: Cosmic Dragon (pure eBPF)` (byte-exact
  history)
- the owner-approved voice fragments ("cold, silent, cosmic dragon"
  in the release-notes generator's aesthetic — the generator itself
  retired in night-simple-1, the fragments stay) — motto fragments,
  not noun phrases
- the dated record trees (docs/audits/, docs/research/,
  docs/archive/, the CHANGELOG's released sections) quote the
  retired `cosmic dragon` family as it was written at the time —
  history, never re-cased

Since NIGHT-audit-2 the casing law is machine-enforced beside the
zyntralium law: `scripts/gates/check-name-case.py` fails on any casing
of `cosmic dragon` outside the lowercase form and the verbatim
families above, and on any spelling of the oQs-ZADC name outside
the exact brand form and the `OQS_ZADC_*` identifier family.

---

## 4. Logo

### 4.1. Logo file

The official logo is located at [`assets/zyntralium-original-logo-2027.png`](../assets/zyntralium-original-logo-2027.png).

### 4.2. Usage rules

- **Clear space**: maintain padding equal to at least 25% of the logo height on all sides
- **Aspect ratio**: always preserve the original aspect ratio — do not stretch or distort

### 4.3. The immutable master (LTS governance)

[`assets/zyntralium-original-logo-2027.png`](../assets/zyntralium-original-logo-2027.png)
is the one and only approved master identity, permanently frozen for
the project's lifetime:

> **Policy version 1.1** (2027-01-01) — the owner executed the
> pre-LTS master upgrade ahead of the LTS release: the newly picked
> 1254x1254 master, through the same tools.md 68 px corner pass,
> replaces the 2026 master, which retired to git history under the
> archive law below (the superseded master and its detached `.asc`
> stay retrievable at their commits). The permanence law re-baselines
> on the 2027 master: no redesign from the LTS release onward.
> Version 1.0 (2026-11-28) governed the 2026 master from its
> selection to this upgrade; the dated record of the event is
> [docs/audits/NIGHT_ART_MASTER_2_PRE_LTS_MASTER_UPGRADE_2027-01-01.md](audits/NIGHT_ART_MASTER_2_PRE_LTS_MASTER_UPGRADE_2027-01-01.md).

- **No redesign** — no regeneration, replacement, or reinterpretation;
  geometry, proportions, emblem, colors, and visual character do not
  move. LTS means no future redesign.
- **Technical conversions only** — format and size changes that
  preserve the original visual identity are permitted; every export
  must reproduce the master, never reinterpret it.
- **The archive is git history** — superseded artwork is a commit,
  not a file: the interim `z.png` pass retired at `b9a7766` (2026-11-28),
  the 2026 master at the 2027-01-01 pre-LTS upgrade, and every
  earlier iteration stays retrievable forever; nothing is
  deleted, and the active `assets/` set carries only the master.
- **Provenance is time plus bytes** — the GPG-signed commit chain
  dates every change, and the three evidence sidecars
  (`assets/signature.b3sum`, `signature.sha512sum`,
  `signature.shake256`) pin the five-path signed set — the master
  logo, the two eagle-eyes captures, and the two D5 GPG trust
  anchors; one `b3sum -c assets/signature.b3sum`
  run at the repo root names a swapped or re-encoded logo; since
  night-art-master-1 the wholesale gate (section 24) runs all three
  lanes on every push, so the proof is enforced, not just available.
  The repository's [IP-EVIDENCE vault](../IP-EVIDENCE/README.md)
  carries the full committed lineage — every distinct artwork state
  byte-extracted from history under triple-hash manifests — while the
  owner's private evidence vault holds the raw creative trail
  (design sources, prompts); this repository holds the master, the
  lineage, and the proofs.
- **Scope law** — branding lives in `assets/` and documentation only:
  no image dependencies, no embedded artwork in the kernel, eBPF, or
  runtime components. The binary's identity is the `sig` provenance
  depth system, not a picture.
- **The fork boundary rides the same proofs** — a contribution fork
  must keep the asset bytes digest-identical or name the change in a
  signed commit; see the trademark rules and the
  [signature-assets](../assets/signature-assets.md) protocol.

### 4.4. The name's origin record (the provenance chain)

The name itself carries the same evidence discipline: the origin
declaration lives in [BRAND_ORIGIN.md](../BRAND_ORIGIN.md) (creator,
first documented adoption 2026-12-17, the zelynic lineage), and its
bytes are anchored, not just committed:

- **The pinned digest** — `BRAND_ORIGIN.md.sha256sum` carries the
  file's SHA-256 (`10e59f83...99abba`); one `sha256sum -c` run at
  the repo root names any silent edit.
- **The Bitcoin anchor** — `BRAND_ORIGIN.md.ots` is the upgraded
  OpenTimestamps receipt: the attested calendar digest sits in the
  coinbase commitment of Bitcoin block **980558** (block hash
  `00000000000000000000b42a5caed9ba9a5755844c9ef88f133b387f09a49a88`),
  so the declaration provably existed by that block. The receipt
  keeps the calendar pending attestations beside the Bitcoin one;
  a local node (or a block-explorer cross-check) upgrades them the
  same way.
- **The anchor makes the file immutable** — any edit to
  BRAND_ORIGIN.md changes its digest and orphans the anchor; the
  document is corrected by a new dated record beside it, never by
  rewriting the anchored bytes.
- **The signature chain** — the declaration rides the repository's
  maintainer-verification system (the pinned GPG fingerprint in
  `assets/gpg/pinned-maintainer-fpr.txt`, the DCO sign-off law);
  the timestamp proves existence-in-time, the signature and DCO
  prove authorship — the two answers are deliberately separate.

---

## 5. Tone of Voice

zyntralium's communication should be technical, authoritative, and direct.

- **Factual** — describe capabilities and validation status clearly (e.g., "Validated on Arch/CachyOS")
- **Concise** — respect the user's time in CLI output and documentation
- **Transparent** — explain backend choices and requirements (root, kernel versions)

---

## 6. Third-party Usage

External projects or articles referencing zyntralium should:

- Use the correct project name: zyntralium (always lowercase)
- Link to the official repository: <https://github.com/oxyzenQ-systems/zyntralium>
- Acknowledge it as a Rust-based CLI tool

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

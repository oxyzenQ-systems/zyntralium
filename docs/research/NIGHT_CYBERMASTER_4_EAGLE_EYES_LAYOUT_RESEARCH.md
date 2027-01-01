<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# night-cybermaster-4: the eagle-eyes monitoring layout, audited end to end

Date: 2027-01-01. Scope: the ranked frame of `zyntralium ee` (title bar,
header, ranked rows, the deep line, the footer tiers) as the tree renders
it at commit `f173a2a`. Method: real frames composed through
`render_eagle_eyes_at` at 80x24, 120x30 and 200x30 with a four-cgroup
fixture (chrome, firefox, curl, wget; no sockets, so no deep lines),
read against the composers that produce them (`src/ebpf/render/
eagle_columns.rs`, `eagle_row.rs`, `eagle_table.rs`, `footer_grip.rs`).
Every number below is measured on those frames or read from the named
constant; the two candidate layouts are drawings, marked as such.

This brief records the findings and two candidate refreshes. The
owner's decision (2027-01-01, same day): **option A**, landed as
`da50042` (the title law and the reseat: titles centered, the
retrans cell 9 wide and seated right of total, the full rung's
threshold 62 -> 64) and `eb8c7ce` (the deep legend's retirement: the
law line moved to `ee --help` and the `--depth` report's traffic
section, the Full footer dropped to its ten pinned rows). Option B
followed on the same day as its own task (night-engrave-monitor):
implemented for review on the branch `band_monitor`, never merged
unreviewed — the stage (the body centers at a fixed 100-column
width), the quality rung (the retrans share and the rtt pair ride
the row, the deep line retires above the stage), the status strip
under the title, and the three-row bottom band (the key hints, the
owner's gap, the stamp as the frame's last row). The branch carries
the re-cut's pins and docs; main keeps option A until the owner's
verdict. Two shapes differ from the section 5 drawing on purpose:
the stamp is the frame's last row (the owner's NIGHT-engrave-3 law
outranks the drawing's trailing air), and the rtt cell is 16
columns wide because the kernel's rtt renders in fractional
milliseconds (`40.2ms ±14.6ms`), so the label column is 29, not 38.
This record's frames are the before-evidence either way.

## 1. The reported collision: `upload retrans`

The owner read the header as one phrase, `upload retrans`, and asked
whether the two titles collide. They do not overlap, but they sit one
column apart, and the cause is exact.

The full-rung header (`eagle_row.rs`, `render_eagle_header`) is written as

```text
{gutter}{title:<title_w$} {:>w1$} {:>w2$} {:>wr$} {:>w3$}
                      download  upload  retrans  total
```

Every title is right-aligned in a cell as wide as the figures under it:
the three byte columns are 10 columns (`NUM_W`), the retrans column is 7
(`RETRANS_W`), and a one-column separator sits between cells. A
right-aligned title ends flush with its cell, so the air between two
titles is the separator plus the LEADING slack of the right title:

| pair | left cell | right title | right slack | air |
|---|---|---|---|---|
| download -> upload | 10 | `upload` (6) in 10 | 4 | 1 + 4 = 5 |
| upload -> retrans | 10 | `retrans` (7) in 7 | 0 | 1 + 0 = **1** |
| retrans -> total | 7 | `total` (5) in 10 | 5 | 1 + 5 = 6 |

`RETRANS_W` equals the length of its own title, so that title has no
slack and lands one column after `upload`, while its neighbours get five
and six. The rendered header carries exactly this rhythm at 80, 120 and
200 columns (measured: 5, 1, 6). A data row hides the defect only
because its retrans figure is a short count in a 7-wide cell; the header
is the tightest line of the table and the one the eye uses to name the
columns.

A second cause is semantic. `retrans` is the row's walk-to-walk retransmit
count over all of its TCP sockets, a whole-row quality figure, but it is
seated between the two directional rate columns and the session total:
`download | upload | retrans | total`. A column placed after `upload`
reads as belonging to upload.

## 2. The frame as rendered

80x24, the composer's own output with the escapes stripped:

```text
 ╭────────────────────────── zyntralium eagle-eyes ───────────────────────────╮
 │                                                                            │
 │=> top process                      download     upload retrans      total  │
 │────────────────────────────────────────────────────────────────────────────│
 │    1  cg:2 (chrome)              812.3 KB/s   1.0 MB/s       —     1.8 MB  │
 │    2  cg:1 (firefox)               1.4 MB/s 240.0 KB/s       —     1.6 MB  │
 │    3  cg:3 (curl)                 12.0 KB/s          —       —    12.0 KB  │
 │    4  cg:4 (wget)                         —    450 B/s       —      450 B  │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │────────────────────────────────────────────────────────────────────────────│
 │  top consumer is chrome                                                    │
 │  8 packets + 4 cgroups                                                     │
 │  total usage internet in 1h:2m = 3.5 MB                                    │
 │  deep: rtt ± is RFC 6298 rttvar · retrans counted per 3s walk · quic = [enc│
 │  peak arrival dl | ul = 2.2 MB/s | 1.2 MB/s                                │
 │  avg arrival dl | ul = 598 B/s | 333 B/s                                   │
 │  limit target with 'sudo zyntralium s chrome 100kb'                        │
 │                                                                            │
 │  1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section       │
 │                                                                            │
 │  v80.8.1 (f173a2a) by rezky_nightky (oxyzenQ)                              │
 ╰────────────────────────────────────────────────────────────────────────────╯
```

Three facts ride in this frame. The footer holds 11 of the 24 rows, so
the table keeps 7 (at 30 rows it keeps 13). The deep legend is cut at
the rail (`quic = [enc`); its full text is 86 columns long and
only fits from 120 columns up. And the numeric block is pinned to the right:
the planner is fed the frame's content width (the terminal width minus
the two rails), and the label column absorbs everything the rank lane,
the four numeric cells and the right gutter leave. The label cell is 26
columns at 80, 66 at 120 and 146 at 200; a 13-column name leaves 14, 54
and 134 blank columns before its figures.

## 3. Findings

| # | Finding | Evidence | Weight |
|---|---|---|---|
| 1 | Header titles sit 5 / 1 / 6 columns apart; `upload retrans` reads as one phrase | the format string above; the header at 80, 120 and 200 columns | the owner's report |
| 2 | `retrans`, a whole-row figure, is seated inside the directional group | `eagle_columns.rs` full rung: dl, ul, retrans, total | reading |
| 3 | The retrans family is shown twice per row: the bare count in the column and `retrans N/M segs (P%)` on the deep line | `eagle_table.rs` row loop, `deep.rs` | density |
| 4 | The numeric block is right-pinned at every width; on wide terminals a void opens inside each row (134 columns at 200) | the 120 and 200 frames; the label cell widths above | reading at width |
| 5 | The Full footer is 11 rows; at 24 rows it leaves 7 table rows, and each app with sockets takes 2 (the deep line), so 3 apps fit; at 30 rows, 6 | the frame's separators; `footer.rs` `lines()`: 11/10/5/3; `eagle_table.rs` `need = 1 + details + deep` | vertical budget |
| 6 | The deep legend is a static law text shown on every frame and is cut at the rail below 120 columns | the frame above (the 120 frame shows the whole text) | noise |
| 7 | Byte figures keep one decimal and promote at the edge, each cell carrying its unit (`812.3 KB/s`, `1.0 MB/s`): magnitudes down a column do not share a unit, so the digits do not align on the decimal point | `docs/USAGE.md` eagle-eyes section; the frame | the owner's law, kept |
| 8 | The rank lane is 7 columns (a 3-column marker lane, 2 rank digits, a 2-column gap); the whole row is painted by rank (1 hot, 2 warn, 3+ ok) | `eagle_row.rs` | kept |
| 9 | The status line packs the cadence, the theme name and four key hints into one hyphen-separated sentence | `footer_grip.rs` status row | minor |

Finding 7 is a law the owner set (one decimal, promotion at the rounding
edge, never a bare count); neither option below touches it.

## 4. Option A: Rhythm (surgical, the structure kept)

What changes:

1. **Title law.** Titles are centered over their cells, and every cell
   is at least two columns wider than its title (`RETRANS_W` 7 -> 9).
   The full rung's threshold moves from 62 to 64 columns; the 54..=61
   band and the narrower rungs are unchanged. At 80 columns the label
   cell shrinks from 26 to 24 columns (the wider retrans cell's cost);
   a 13-column name still fits whole.
2. **Reseat `retrans`** to the right of `total`: the rate pair, then the
   session figure, then the quality figure, so no column sits between
   upload and the total. Zero width cost; the right-gutter contract
   holds (the rightmost cell still closes two columns short of the rail).
3. **The legend leaves the frame.** `deep: rtt ± is RFC 6298 rttvar ...`
   is documentation: it moves to `zyntralium ee --help` and the
   `--depth` report, and the Full footer drops from 11 rows to 10.

The arithmetic, with cells of 10 / 10 / 10 / 9 and centered titles: the
titles sit 4, 5 and 5 columns apart (today 5, 1, 6). The reseat costs
the perfect rhythm: kept in today's order the same titles would sit 4, 4
and 4 apart, but `retrans` would stay between upload and total. The
grouping is worth the one column.

What it fixes: findings 1, 2, 6 and half of 5 (one more table row at
every height). What it leaves: findings 3, 4 and 9.

Cost: three constants and one format string in `eagle_columns.rs` /
`eagle_row.rs`, one line removed in `footer_grip.rs`, the help text row,
and the pins that name column positions (`eagle_tests.rs`,
`eagle_width_tests.rs`, `footer_tests.rs`). An afternoon; the
degradation ladder, the pool law and the zero-heap pins are untouched.

The numeric block under Option A (a drawing, computed from the cell
widths):

```text
download    upload     total     retrans
812.3 KB/s   1.0 MB/s     1.8 MB         —
  1.4 MB/s 240.0 KB/s     1.6 MB         —
```

## 5. Option B: Band (the 2027 re-cut)

Three bands, each with one job, and a table of fixed content width
centered inside the frame beyond 100 columns.

**Top band.** The title bar, then ONE status strip that carries the
census family the footer spreads over four rows today: the top consumer,
the packet and cgroup counts, the session clock and total, and from 100
columns up the peak pair.

**Middle band.** The table. Below 100 columns it keeps today's ladder,
A's title law and the deep line. At 100 columns and wider its content
width is fixed at 100 (rank lane 7, label 38, download 10, upload 10,
total 10, retrans 9, rtt 9, right gutter 2), the quality figures join
the row (the retrans count and share, rtt), the deep line is retired,
and the table is centered with equal air on both sides instead of a
void inside the rows.

**Bottom band.** Three rows: the cadence, the theme name and the key
hints on one line; the version line; one row of air. The legend is gone
from the frame (as in A); the limit suggestion moves to the `--depth`
report.

80x24 under Option B, a drawing built to the frame's real row budget
(top border, strip, separator, header, separator, 15 table rows, three
footer rows, bottom border):

```text
 ╭────────────────────────── zyntralium eagle-eyes ───────────────────────────╮
 │ chrome · 8 packets + 4 cgroups · 1h:2m = 3.5 MB                            │
 │────────────────────────────────────────────────────────────────────────────│
 │=> top process                  download    upload     total     retrans    │
 │────────────────────────────────────────────────────────────────────────────│
 │    1  cg:2 (chrome)           812.3 KB/s   1.0 MB/s     1.8 MB         —   │
 │    2  cg:1 (firefox)            1.4 MB/s 240.0 KB/s     1.6 MB         —   │
 │    3  cg:3 (curl)              12.0 KB/s          —    12.0 KB         —   │
 │    4  cg:4 (wget)                      —    450 B/s      450 B         —   │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │                                                                            │
 │ 1s realtime · theme oQs · q quit · t theme · ↑↓ scroll · ←→ section        │
 │ v80.8.1 (f173a2a) by rezky_nightky (oxyzenQ)                               │
 │                                                                            │
 ╰────────────────────────────────────────────────────────────────────────────╯
```

What it fixes: every finding except 7 and 8. At 80x24 the table grows
from 7 rows (3 apps with deep lines) to 15 (7 apps); at 120x30, where
the quality figures ride the row, from 13 rows (6 apps) to 21 apps. The
wide-terminal void closes.

Cost: a new composer for the status strip and the key-hint row; the
footer tier ladder collapses to one shape (the Minimal and Tiny tiers
keep the status strip and the hint row only); the column planner gains
the 100-column shape and the centered-stage math; roughly forty pins
across `eagle_*`, `footer_*`, `border_*` and `detail_*` tests are
re-cut, and the zero-heap pins must hold for the new rows (every line
through the pool). Days, not an afternoon. The risk is scope: it
re-defines the frame the owner has used daily, so it should land behind
the owner's explicit choice, with this record's frames as the
before/after evidence.

## 6. Comparison

| | A: Rhythm | B: Band |
|---|---|---|
| Fixes `upload retrans` | yes (titles 4, 5, 5 apart; retrans reseated) | yes |
| Wide-terminal void | no | yes (centered 100-column table) |
| Apps listed at 80x24 | 4 (one more table row) | 7 |
| Apps listed at 120x30 | 6 | 21 |
| Static legend in the frame | removed | removed |
| Laws kept | units per cell, ladder, right gutter, zero heap, vocabulary | same |
| Pins re-cut | column positions, footer rows | about forty |
| Effort | an afternoon | days |
| Daily reading | today's frame, readable | a denser, quieter frame |

## 7. Recommendation

Land A now: it removes the reported misread at the source and gives the
header a near-uniform rhythm, and it is small enough to prove in one
push. Treat B as the 2027 edition and schedule it as its own task: it
absorbs A's title law and reseat, and its worth depends on the owner's
terminal — the void it closes only exists on wide screens, and the rows
it frees only matter on short ones. Both options keep the vocabulary
unabbreviated (`download`, `upload`, `retrans`, `total`), the rank tiers,
and every law in `docs/USAGE.md`'s eagle-eyes section.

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

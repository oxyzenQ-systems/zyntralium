<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# night-cybermaster-4: the eagle-eyes monitoring layout, audited end to end

Date: 2027-01-01. Scope: the ranked frame of `zyntralium ee` (title bar,
header, ranked rows, the deep line, the footer tiers) as the tree renders
it at commit `9dbd2fc`. Method: real frames composed through
`render_eagle_eyes_at` at 80x24, 120x30, 160x30 and 200x30 with a
four-cgroup fixture, read against the composers that produce them
(`src/ebpf/render/eagle_columns.rs`, `eagle_row.rs`, `eagle_table.rs`,
`footer_grip.rs`). Every number below is measured on those frames or read
from the named constant; nothing is estimated.

This brief records the findings and two candidate refreshes. It changes
no layout: the choice is the owner's.

## 1. The reported collision: `upload retrans`

The owner read the header as one phrase, `upload retrans`, and asked
whether the two titles collide. They do not overlap, but they sit one
column apart, and the cause is exact.

The full-rung header (`eagle_row.rs`, `render_eagle_header`) is written as

```text
{gutter}{title:<title_w$} {:>10} {:>10} {:>7} {:>10}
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
and six. The data rows do not show the defect (the retrans figures are
short, so the cells carry air); the header is the tightest line of the
table and the one the eye uses to name the columns.

A second cause is semantic. `retrans` is the row's walk-to-walk retransmit
count over all of its TCP sockets, a whole-row quality figure, but it is
seated between the two directional rate columns' neighbour and the
session total: `download | upload | retrans | total`. A column placed
after `upload` reads as belonging to upload.

## 2. The frame as rendered

80x24 (the composer's own output, escapes stripped):

```text
 ╭────────────────────────── zyntralium eagle-eyes ───────────────────────────╮
 │                                                                            │
 │=> top process                      download     upload retrans      total  │
 │────────────────────────────────────────────────────────────────────────────│
 │    1  cg:2 (chrome)              812.3 KB/s   1.0 MB/s       —     1.9 MB  │
 │    2  cg:1 (firefox)               1.4 MB/s 240.0 KB/s       —     1.6 MB  │
 │    3  cg:3 (curl)                 12.0 KB/s          —       —    12.0 KB  │
 │    4  cg:4 (wget)                         —    450 B/s       —      450 B  │
 │                                                                            │
 │────────────────────────────────────────────────────────────────────────────│
 │  top consumer is chrome                                                    │
 │  8 packets + 4 cgroups                                                     │
 │  total usage internet in 1h:2m = 3.5 MB                                    │
 │  deep: rtt ± is RFC 6298 rttvar · retrans counted per 3s walk · quic = [enc│
 │  peak arrival dl | ul = 2.2 MB/s | 1.3 MB/s                                │
 │  avg arrival dl | ul = 597 B/s | 346 B/s                                   │
 │  limit target with 'sudo zyntralium s chrome 100kb'                        │
 │                                                                            │
 │  1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section       │
 │                                                                            │
 │  v80.8.1 (9dbd2fc) by rezky_nightky (oxyzenQ)                              │
 ╰────────────────────────────────────────────────────────────────────────────╯
```

At 200 columns the same frame's rows are identical on the right and the
label column absorbs every spare column: `label_w = width - 50`, so the
label cell is 150 columns wide for names of about 14, and the figures
stay pinned two columns from the right rail. Between `cg:2 (chrome)` and
`812.3 KB/s` the row carries about 130 blank columns.

## 3. Findings

| # | Finding | Evidence | Weight |
|---|---|---|---|
| 1 | Header titles sit 5 / 1 / 6 columns apart; `upload retrans` reads as one phrase | the format string above; the 80-column frame | the owner's report |
| 2 | `retrans`, a whole-row figure, is seated inside the directional group | `eagle_columns.rs` full rung: dl, ul, retrans, total | reading |
| 3 | The retrans family is shown twice per row: the bare count in the column and `retrans N/M segs (P%)` on the deep line | `eagle_table.rs` row loop, `deep.rs` | density |
| 4 | The numeric block is right-pinned at every width; on wide terminals a void opens inside each row | `label_w = width - 50`; 120/160/200 frames | reading at width |
| 5 | The Full footer is 11 rows; at 24 rows it leaves 7 table rows, and each app with sockets takes 2 (the deep line), so 3 apps fit | `footer.rs` `lines()`: 11/10/5/3; `eagle_table.rs` `need = 1 + details + deep` | vertical budget |
| 6 | The deep legend is a static law text shown on every frame and is cut at 80 columns (`quic = [enc`) | `footer_grip.rs` Full tier; the frame above | noise |
| 7 | Byte figures keep one decimal and promote at the edge, each cell carrying its unit (`812.3 KB/s`, `1.0 MB/s`): magnitudes down a column do not share a unit, so the digits do not align on the decimal point | `docs/USAGE.md` eagle-eyes section; the frame | the owner's law, kept |
| 8 | The rank lane is 7 columns (a 3-column `=>` marker lane, 2 rank digits, a 2-column gap); the whole row is painted by rank (1 hot, 2 warn, 3+ ok) | `eagle_row.rs` | kept |
| 9 | The status line packs five key hints and the theme name into one hyphen-separated sentence | `footer_grip.rs` status row | minor |

Finding 7 is a law the owner set (one decimal, promotion at the rounding
edge, never a bare count); neither option below touches it.

## 4. Option A: Rhythm (surgical, the structure kept)

What changes:

1. **Title law.** Titles are centered over their cells and every cell is
   at least two columns wider than its title (`RETRANS_W` 7 -> 9). The
   air between titles becomes 4 / 4 / 4 at the full rung:

   ```text
   => top process                     download    upload    retrans     total
   ```

   The full rung's threshold moves from 62 to 64 columns; the 54..=61
   band and the narrower rungs are unchanged.
2. **Reseat `retrans`** to the right of `total`: the rate pair, then the
   session figure, then the quality figure, so no column sits between
   the two directional columns' neighbour and the total. Zero width
   cost; the right-gutter contract holds (the rightmost cell still
   closes two columns short of the rail).
3. **The legend leaves the frame.** `deep: rtt ± is RFC 6298 rttvar ...`
   is documentation: it moves to `zyntralium ee --help` and the
   `--depth` report, and the Full footer drops from 11 rows to 10.

What it fixes: findings 1, 2, 6 and half of 5 (one more table row at
every height). What it leaves: findings 3, 4 and 9.

Cost: three constants and one format string in `eagle_columns.rs` /
`eagle_row.rs`, one line removed in `footer_grip.rs`, the help text row,
and the pins that name column positions (`eagle_tests.rs`,
`eagle_width_tests.rs`, `footer_tests.rs`). An afternoon; the
degradation ladder, the pool law and the zero-heap pins are untouched.

80x24 under Option A (the numeric block):

```text
 │=> top process                    download    upload      total    retrans │
 │    1  cg:2 (chrome)            812.3 KB/s   1.0 MB/s     1.9 MB          — │
 │    2  cg:1 (firefox)             1.4 MB/s 240.0 KB/s     1.6 MB          — │
```

## 5. Option B: Band (the 2027 re-cut)

Three bands, each with one job, and a table of fixed content width
centered inside the frame the way the title bar already is.

**Top band.** The title bar, then ONE status strip that carries the
census family the footer spreads over four rows today: the top
consumer, the app and packet counts, the session clock and total, and
the peak pair.

**Middle band.** The table. Its content width is fixed at 100 columns:
the rank lane, a 32-column label cell, the rate pair, the total, and a
quality group (`retrans`, and at 100 columns and wider `rtt`) on the
SAME row, so the deep line's figures leave their second row. Terminals
narrower than 100 columns keep today's ladder and the deep line. At
wider terminals the table is centered with equal air on both sides
instead of a void inside the rows.

**Bottom band.** Three rows: the key hints as a key-cap line, the
version line, and one row of air. The legend is gone from the frame
(as in A); the limit suggestion moves to the status strip's right end.

80x24 under Option B:

```text
 ╭────────────────────────── zyntralium eagle-eyes ───────────────────────────╮
 │ chrome · 4 apps · 8 pkts · 1h 2m · 3.5 MB · peak ↓ 2.2 MB/s ↑ 1.3 MB/s     │
 │────────────────────────────────────────────────────────────────────────────│
 │    process                 download     upload      total       retrans    │
 │  1  chrome                812.3 KB/s    1.0 MB/s     1.9 MB            12  │
 │  2  firefox                1.4 MB/s  240.0 KB/s     1.6 MB             1  │
 │  3  curl                  12.0 KB/s          —      12.0 KB             —  │
 │  4  wget                         —    450 B/s       450 B             —  │
 │    ... 9 more apps                                                        │
 │────────────────────────────────────────────────────────────────────────────│
 │  q quit   t theme   ↑↓ scroll   ←→ section       v80.8.1 · rezky_nightky  │
 ╰────────────────────────────────────────────────────────────────────────────╯
```

What it fixes: every finding except 7 and 8. At 24 rows the table grows
from 7 rows (3 apps with deep lines) to 15 rows (15 apps, one row
each); at 30 rows from 13 to 21. The wide-terminal void closes.

Cost: a new composer for the status strip and the key-cap row; the
footer tier ladder collapses to one shape (the Minimal and Tiny tiers
keep the status strip and the key-cap row only); the column planner
gains the quality group and the centered-stage math; roughly forty
pins across `eagle_*`, `footer_*`, `border_*` and `detail_*` tests are
re-cut, and the zero-heap pins must hold for the new rows (every line
through the pool). Days, not an afternoon. The risk is scope: it
re-defines the frame the owner has used daily, so it should land behind
the owner's explicit choice, with the research record and the fixture
frames as the before/after evidence.

## 6. Comparison

| | A: Rhythm | B: Band |
|---|---|---|
| Fixes `upload retrans` | yes (4/4/4 rhythm, retrans reseated) | yes |
| Wide-terminal void | no | yes |
| Rows at 80x24 | 8 table rows (4 apps with deep lines) | 15 apps |
| Static legend in the frame | removed | removed |
| Laws kept | units per cell, ladder, right gutter, zero heap, vocabulary | same |
| Pins re-cut | column positions, footer rows | about forty |
| Effort | an afternoon | days |
| Daily reading | today's frame, readable | a denser, quieter frame |

## 7. Recommendation

Land A now: it removes the reported misread at the source and gives the
header one rhythm, and it is small enough to prove in one push. Treat B
as the 2027 edition and schedule it as its own task: it absorbs A's
title law and reseat, and its worth depends on the owner's terminal —
the void it closes only exists on wide screens, and the rows it frees
only matter on short ones. Both options keep the vocabulary unabbreviated
(`download`, `upload`, `retrans`, `total`), the rank tiers, and every
law in `docs/USAGE.md`'s eagle-eyes section.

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

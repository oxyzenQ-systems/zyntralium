// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The band frame's tiers and census (night-engrave-monitor, the
//! Band edition — the grip footer's module re-cut): the ranked
//! frame is three bands, each with one job —
//!
//! ```text
//! ╭────────────────────── zyntralium eagle-eyes ──────────────────────╮  <- the frame's top border
//! │  chrome · 8 packets + 4 cgroups · 1h:2m = 3.5 MB                  │  <- the status strip (render/strip.rs)
//! │────────────────────────────────────────────────────────────────────│  <- purple grid, flush to the rails
//! │=> top process                  download    upload     total     retrans│  <- the table (render/eagle_table.rs)
//! │────────────────────────────────────────────────────────────────────│
//! │    1  cg:2 (chrome)           812.3 KB/s   1.0 MB/s     1.8 MB         —│
//! │                                                                       │
//! │  1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section│  <- the key hints (render/footer_grip.rs)
//! │                                                                       │  <- the owner's gap above the stamp
//! │  v80.8.1 (a1b2c3d) by rezky_nightky (oxyzenQ)                        │  <- the build stamp, the frame's last row
//! ╰────────────────────────────────────────────────────────────────────╯
//! ```
//!
//! The census family the NIGHT-engrave-4 footer spread over seven
//! rows (the consumer headline, the packets, the usage story, the
//! peak and average pairs, the limit suggestion) rides the TOP
//! band's one strip now, so the table keeps every row the
//! paragraphs cost — the layout audit's finding 5 (at 24 rows the
//! engraved footer left 7 table rows, 3 apps with deep lines; the
//! band frame leaves 15). The limit suggestion rides the `--depth`
//! report's act-on-this tail, where the copy-paste commands already
//! live.
//!
//! Two contracts live here:
//! - **The tiers**: the compression ladder short terminals walk
//!   down (the air first, then the version stamp, then the strip
//!   and its grid) so the key hints and at least one table row
//!   survive at every height.
//! - **The census**: the session figures the strip renders,
//!   gathered where they render (NIGHT-engrave-4's law — pure board
//!   sums, saturating).
use std::time::Duration;

use super::SessionAcc;
pub(super) use super::footer_grip::{build_grip_footer, build_grip_footer_into};
use crate::ebpf::identity::IdentityMap;
use crate::output::theme;
use crate::output::{ColorCapability, capability, grey_open, reset};

/// The table's own chrome: the column header and the purple grid
/// line under it (night-engrave-monitor: the title bar, the status
/// strip, and the strip's grid are the TIER's top rows —
/// [`FooterTier::top`] — so the budget reads each tier's shape).
pub(super) const TABLE_CHROME: usize = 2;

/// Compression tiers for the band frame (NIGHT-boost-14;
/// NIGHT-engrave-4 re-cut the ladder for the rebuilt block;
/// night-engrave-monitor re-cut it again for the three bands): short
/// terminals give rows back to the table in a fixed order — the
/// air above the stamp, then the stamp itself, then the strip's
/// grid, then the strip — while the key hints and one table row
/// survive in every tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FooterTier {
    /// The strip and its grid above the table; the key hints, the
    /// owner's gap above the stamp, and the version stamp below it
    /// (the stamp is the frame's last row).
    Full,
    /// The gap above the stamp drops: the hints and the stamp close
    /// the frame; the strip and its grid stay.
    Compact,
    /// The stamp drops and the strip loses its grid: the strip sits
    /// directly above the column header, the hints close the frame
    /// (survival height — every row the frame can spare is a data
    /// row).
    Minimal,
    /// The survival floor: the strip goes too; the column header,
    /// the rows, and the key hints are the whole frame.
    Tiny,
}

impl FooterTier {
    /// Rows the tier's BOTTOM band occupies (the builder measures
    /// the real block; this is the budget the ladder plans with).
    pub(super) fn lines(self) -> usize {
        match self {
            FooterTier::Full => 3,
            FooterTier::Compact => 2,
            FooterTier::Minimal => 1,
            FooterTier::Tiny => 1,
        }
    }

    /// Rows the tier places between the title bar and the table's
    /// column header: the status strip and, on the two richest
    /// tiers, the grid that roofs the table.
    pub(super) fn top(self) -> usize {
        match self {
            FooterTier::Full | FooterTier::Compact => 2,
            FooterTier::Minimal => 1,
            FooterTier::Tiny => 0,
        }
    }
}

/// Pick the richest footer tier the terminal can carry while still
/// showing at least one table row (NIGHT-boost-14): the budget is
/// the title bar, the tier's top rows, the table's chrome (header
/// plus grid), the tier's bottom band, and one data row. The
/// classic 80x24 earns Full (23 content rows against the 9 Full
/// needs), a 10-row window drops to Compact, and the survival floor
/// holds from 6 rows down. `extra` accounts for the rare
/// identities-unresolved note that rides under the strip.
#[must_use]
pub(super) fn plan_footer_tier(height: usize, extra: usize) -> FooterTier {
    for tier in [
        FooterTier::Full,
        FooterTier::Compact,
        FooterTier::Minimal,
        FooterTier::Tiny,
    ] {
        if height > 1 + tier.top() + TABLE_CHROME + tier.lines() + extra {
            return tier;
        }
    }
    FooterTier::Tiny
}

/// A full-width purple grid line (NIGHT-boost-14; flush to the rails
/// since NIGHT-engrave-3): the table's border family — under the
/// column header, and roofing the pinned footer block. Same purple
/// as the header text above it, the owner's "same as above"
/// contract. The dashes begin at the content's column 0: the line
/// JOINS the left rail with no gap (the owner's `|---`, never
/// `| ---`) and ends flush against the right one — the frame's
/// horizontals integrate with its border, edge to edge.
///
/// NIGHT-engrave-5: promoted pub(crate) + re-exported from the
/// render root — the status and list-apps tables (the report
/// surfaces outside this module) borrow the exact same grid so
/// every zyntralium table answers to one border family.
///
/// NIGHT-engrave-11 (the horizontal masterclass): at the
/// sweep-capable depths the grid paints per column with the SAME
/// chroma method the vertical rails ride ([`super::border::sweep_run`]
/// — the same wave the title bar and the closing floor sweep), so
/// every horizontal line the frame draws speaks the one gradient.
/// The flat rungs keep their exact bytes: Color16's flat brand SGR
/// (sixteen colors cannot ramp within one hue — a flat line beats
/// a noisy one) and Mono's plain glyphs. One trailing reset only:
/// the flank loop re-opens the terminal background after the
/// grid's single trailing reset exactly as it did before the
/// sweep (the wrap row contract, unbroken).
#[must_use]
pub(crate) fn grid_line(width: usize) -> String {
    let mut out = String::new();
    grid_line_into(width, &mut out);
    out
}

/// The into-twin of [`grid_line`] (night-frontier-Z11, the frame
/// render's allocation ladder stage 1): the same bytes into a
/// caller-owned buffer — the frame path pops a pooled row, this
/// writes into it, and the warm buffer takes the grid with zero
/// heap events in steady state. The owned [`grid_line`] stays for
/// the report surfaces' one-shot tables.
pub(crate) fn grid_line_into(width: usize, out: &mut String) {
    out.clear();
    let cap = capability();
    match cap {
        ColorCapability::Mono => out.extend(core::iter::repeat_n('─', width)),
        ColorCapability::Color16 => {
            // NIGHT-engrave-4's flat brand bytes, written in place:
            // the open SGR, the dash run, the reset — the same bytes
            // brand(&"─".repeat(w)) laid down, no owned Strings.
            out.push_str(crate::output::brand_open());
            out.extend(core::iter::repeat_n('─', width));
            out.push_str(crate::output::reset());
        }
        ColorCapability::TrueColor | ColorCapability::Color256 => {
            let theme = theme::active();
            // One anchor derivation for the line (the border wrap's
            // per-frame contract); the legacy rung's None lets
            // rail_rgb derive its own encoded-channel anchor.
            let anchor = (cap == ColorCapability::TrueColor).then(|| {
                crate::output::chroma::scale_lightness(
                    theme.brand_rgb(),
                    super::border::DARK_FACTOR,
                )
            });
            super::sweep::push_sweep_run(out, '─', 0, width, width, theme, anchor, cap);
            out.push_str(super::border::RESET);
        }
    }
}

/// The census data the footer renders (NIGHT-boost-14; slimmed by
/// NIGHT-engrave-3, REBUILT by NIGHT-engrave-4 with the composition
/// moved into the footer module — gathered where it renders; the
/// NIGHT-engrave-6 speed pair's figures joined the census): the
/// consumer headline's name, the session census figures, the grand
/// total with its per-direction legs, the session peaks, the rare
/// identities note's flag, and the uptime horizon the total row
/// annotates.
pub(super) struct FooterCensus {
    /// The compression tier the terminal earned.
    pub tier: FooterTier,
    /// The session leaderboard's grand accumulated total (u128
    /// since NIGHT-lts-5 — the server long-endurance widening: the
    /// session surface sums wrap-coherent deltas past the exabyte).
    pub grand: u128,
    /// The session's peak per-frame download RATE in B/s
    /// (NIGHT-engrave-6; NIGHT-hunt-38 — the peak is tracked as a
    /// rate at fold time, the delta divided by the span it was
    /// measured over, so the rendered max line never wobbles with
    /// the current frame's span jitter).
    pub peak_dl: u64,
    /// The session's peak per-frame upload rate — the mirror leg.
    pub peak_ul: u64,
    /// The session's accumulated packets (NIGHT-engrave-4: the same
    /// horizon as the bytes — one accumulator in the session state,
    /// both directions).
    pub packets: u64,
    /// How many cgroups the board carries (the frame's own story:
    /// filtered frames count their filtered board).
    pub cgroups: usize,
    /// The rare identities-unresolved note rides along.
    pub identities_unresolved: bool,
    /// The monitor's session uptime (NIGHT-boost-17; folded into the
    /// census row by NIGHT-engrave-1): rendered inside the
    /// `total usage internet in ...` row, in every tier — and the
    /// AVG line's divisor since NIGHT-engrave-6.
    pub uptime: Duration,
}

impl FooterCensus {
    /// Gather the footer's census from the frame's live state
    /// (NIGHT-engrave-4: the composition lives here now, where it
    /// renders — the eagle renderer hands over the board and walks
    /// on). All sums SATURATING (NIGHT-boost-16 lineage): saturated
    /// counters read as their honest ceilings, never panic or wrap.
    /// `peaks` is the session state's running maxima pair
    /// (NIGHT-engrave-6) — RATES at fold since NIGHT-hunt-38, ready
    /// to render with no conversion.
    #[must_use]
    // night-frontier-Z13 stage 4c moved the name resolution out of the
    // census: the rank-1 consumer's display name resolves at the render
    // call site into a capacity-warm buffer and reaches the footer as a
    // &str parameter — the census's owned Option<String> per frame is
    // gone (the old top_proc_name field and its clone-per-frame). The
    // connection map left with it: the census's figures are pure board
    // sums, so the conns parameter went too.
    pub(super) fn gather(
        tier: FooterTier,
        board: &[(u32, SessionAcc)],
        identity: &IdentityMap,
        uptime: Duration,
        peaks: (u64, u64),
    ) -> Self {
        // The census (footer honesty, NIGHT-hunt-15 lineage): every
        // candidate counts, not just the rows the window budget
        // could show — and since NIGHT-engrave-4 every figure on the
        // line rides the SESSION horizon, matching the total row.
        let packets = board
            .iter()
            .map(|(_, a)| a.pkt)
            .fold(0, u64::saturating_add);
        let grand = board
            .iter()
            .map(|(_, a)| a.dl.saturating_add(a.ul))
            .fold(0, u128::saturating_add);
        Self {
            tier,
            grand,
            peak_dl: peaks.0,
            peak_ul: peaks.1,
            packets,
            cgroups: board.len(),
            identities_unresolved: identity.is_empty(),
            uptime,
        }
    }
}

/// The monitor's status line (NIGHT-engrave-2): the frame's legend,
/// relocated from the title bar to the footer, below the limit
/// suggestion — the owner's exact wording `1s realtime - theme
/// oQs - q quit - t theme`, grey like the rest of the
/// subordinate block. Rides every tier: it carries the quit key and
/// the active theme's name, and the theme slot makes every `t`
/// press readable — one grey row repaints through the diff engine.
/// night-improve-58 completes the legend with the four arrow keys
/// (the six-key interactive contract: up/down scroll the focused
/// section, left/right switch it) — the whole key map on the row
/// that already owned it, one spelling, the same place the
/// engrave-3 law pinned it (the legend's ONLY home).
/// night-improve-61 (the revert): the section-switch affordance is
/// the `←→` arrow pair again — night-improve-59's `=>` re-spelling
/// landed on the wrong surface (the owner meant the SECTION HEADER
/// gutter marker, not this legend row), so the legend carries its
/// improve-58 spelling back; the `=>` glyph now lives where the
/// owner pointed it, the focused section's header lane.
/// night-frontier-Z13 stage 5b: the owned one-shot face retired —
/// the focus frame composes through the into-twin (its doc's
/// consumer list named the focus frame next), and no caller reads
/// the owned form anymore.
/// The legend's into-form (night-frontier-Z11): the same bytes the
/// retired one-shot twin carried, into a caller-owned buffer — the
/// realtime figure writes via `write!`, the theme name is a
/// `&'static str`, no owned Strings.
pub(super) fn status_line_into(interval: Duration, out: &mut String) {
    use std::fmt::Write as _;
    out.clear();
    out.push_str("  ");
    out.push_str(grey_open());
    if interval.as_secs() >= 1 {
        let _ = write!(out, "{}s realtime", interval.as_secs());
    } else {
        let _ = write!(out, "{:.1}s realtime", interval.as_secs_f64());
    }
    let _ = write!(
        out,
        " - theme {} - q quit - t theme - ↑↓ scroll - ←→ section",
        crate::output::theme::active().name()
    );
    out.push_str(reset());
}

// NIGHT-boost-14: the footer composition pins live under the single
// test/ tree (cosmostrix Pattern C), #[path]-wired across trees
// exactly like the eagle pins. The tier ladder and the rendered tier
// degradation split into their own file at NIGHT-engrave-4 (one file
// per contract, the same discipline that split these pins from the
// eagle pins); the saturation render pin took its own file at
// NIGHT-engrave-6 when the speed-pair pins pushed the composition
// file past the owner's LOC cap.
#[cfg(test)]
#[path = "../../../test/ebpf/render/footer_tests.rs"]
mod footer_tests;

#[cfg(test)]
#[path = "../../../test/ebpf/render/footer_tier_tests.rs"]
mod footer_tier_tests;

#[cfg(test)]
#[path = "../../../test/ebpf/render/footer_safety_tests.rs"]
mod footer_safety_tests;

#[cfg(test)]
// NIGHT-engrave-7: the census-ladder and brand-tier pins took their
// own file when they pushed footer_tests.rs past the owner's LOC cap.
#[path = "../../../test/ebpf/render/footer_census_tests.rs"]
mod footer_census_tests;

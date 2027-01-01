// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The band frame's status strip (night-engrave-monitor, the Band
//! edition's top band): the census family the engraved footer used
//! to spread over seven rows — the top consumer, the session's
//! packets, the board's cgroup count, the usage horizon and the
//! grand total, the session's peak pair — in ONE grey line under
//! the title bar. The table gets the rows back (every row the
//! footer's paragraphs cost was a row of apps the window could not
//! show — the layout audit's finding 5).
//!
//! The composition is piecewise and honest: every ` · ` segment
//! after the consumer's name rides only when it fits WHOLE inside
//! the width (the two-column right gutter respected); a frame too
//! narrow for a segment drops the segment, never cuts a figure. The
//! name alone may shorten (an ellipsis at the display boundary) —
//! the one living accent the strip carries, the thing to act on.
//! Written into the caller's line through one pooled scratch — the
//! frame's zero-heap law.

use super::footer::FooterCensus;
use super::pool::fit_in_place;
use super::{format_uptime_into, pooled_line, recycle_line};
use crate::ebpf::limiter::{format_bytes_wide_into, format_count_into};
use crate::output::{brand_open, display_width, grey_open, reset};

/// Compose the status strip into `out` (cleared first). `width` is
/// the width the body composes at (the stage, or a narrower frame's
/// own content width).
pub(super) fn status_strip_into(
    out: &mut String,
    census: &FooterCensus,
    width: usize,
    top_name: Option<&str>,
) {
    out.clear();
    out.push_str("  ");
    out.push_str(grey_open());
    let mut used = 2usize;
    if let Some(name) = top_name {
        // The brand accent: the consumer's name in the active
        // theme's brand color, the strip's one non-grey figure.
        // A name wider than the frame's inset leaves shortens with
        // the ellipsis (the frame's own law for over-wide labels).
        let mut shown = pooled_line();
        shown.push_str(name);
        fit_in_place(&mut shown, width.saturating_sub(6).max(4));
        out.push_str(brand_open());
        out.push_str(&shown);
        out.push_str(reset());
        out.push_str(grey_open());
        used += display_width(&shown);
        recycle_line(shown);
    }
    let budget = width.saturating_sub(2);
    let mut seg = pooled_line();
    // The census: the session's packets and the board's cgroups.
    seg.clear();
    if top_name.is_some() {
        seg.push_str(" · ");
    }
    format_count_into(census.packets, &mut seg);
    seg.push_str(" packets + ");
    format_count_into(census.cgroups as u64, &mut seg);
    seg.push_str(" cgroups");
    commit(out, &seg, &mut used, budget);
    // The story: the usage horizon and the grand total alone.
    seg.clear();
    seg.push_str(" · ");
    format_uptime_into(census.uptime, &mut seg);
    seg.push_str(" = ");
    format_bytes_wide_into(census.grand, &mut seg);
    commit(out, &seg, &mut used, budget);
    // The peak pair (the session's peak per-direction arrival rates)
    // — the last to go when the frame narrows.
    seg.clear();
    seg.push_str(" · peak arrival dl | ul = ");
    push_rate(&mut seg, census.peak_dl);
    seg.push_str(" | ");
    push_rate(&mut seg, census.peak_ul);
    commit(out, &seg, &mut used, budget);
    recycle_line(seg);
    out.push_str(reset());
}

/// Append one segment when it fits whole; drop it otherwise. The
/// segment's display width is its char count (every figure here is
/// ASCII or the one-column middle dot).
fn commit(out: &mut String, seg: &str, used: &mut usize, budget: usize) {
    let w = seg.chars().count();
    if *used + w <= budget {
        out.push_str(seg);
        *used += w;
    }
}

/// A rate in bytes per second, spelled with the SI ladder and the
/// `/s` unit — the speed pair's vocabulary.
fn push_rate(out: &mut String, bps: u64) {
    crate::ebpf::limiter::format_bytes_into(bps, out);
    out.push_str("/s");
}

#[cfg(test)]
#[path = "../../../test/ebpf/render/strip_tests.rs"]
mod strip_tests;

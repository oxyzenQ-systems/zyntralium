// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The monitor's opening frame (NIGHT-boost-25) — the prelude the
//! smooth open paints the moment the alt screen enters, so the BPF
//! load runs UNDER the product's chrome instead of after a frozen
//! blank screen.
//!
//! Composition (the live frame's own shapes, deliberately): the
//! eagle-eyes title bar, the breathing gap, one grey
//! `loading observer…` note, and the PINNED footer an empty session
//! renders — the same `build_grip_footer` census-of-nothing the
//! first live frame carries at t=0. The result is the one-row
//! morph: when the observer comes up, the first live frame rewrites
//! the note row (`loading observer…` becomes `waiting for
//! traffic…`) plus whatever traffic already exists; every other row
//! carries byte-identical content (the title bar, the pinned
//! footer), so the in-place rewrite lands the same glyphs — no
//! clear, no flash, no dead air, the masterclass loading the owner
//! asked for.
//!
//! Honesty decisions pinned by tests:
//! - the note says LOADING, not "waiting for traffic" — the observer
//!   is not up yet, and an idle-state message during load would be
//!   a lie (and would make the morph invisible);
//! - the census is the empty session's (no consumer headline, no
//!   limit suggestion — those need a champion the board does not
//!   have yet), with `identities_unresolved: false`: the identity
//!   walk has not RUN, which is not the same as having failed;
//! - the title is the plain `zyntralium eagle-eyes` core — the target
//!   count a filtered frame carries is only known after the
//!   identity resolves, so the title row updates in the first live
//!   frame instead of guessing here.

use std::time::Duration;

use super::border;
use super::footer::{FooterCensus, build_grip_footer, plan_footer_tier};
use super::{FrameGeometry, pooled_line, title_bar_into};
use crate::output::grey;

/// Compose the opening frame: the chrome, the one honest note, and
/// the pinned empty-session footer, wrapped in the frame's rails —
/// exactly `geo.height` rows, like every live frame.
#[must_use]
pub(crate) fn loading_frame(interval: Duration, geo: FrameGeometry) -> Vec<String> {
    let full_width = geo.width;
    let geo = border::content_geo(geo);

    let mut lines = Vec::with_capacity(geo.height + 1);
    // NIGHT-engrave-8: the bar composes at the FRAME's width —
    // one column inside the terminal — so wrap's leading inset
    // lands the corners one column from each edge.
    // night-frontier-Z11: the bar writes into a pooled row (the
    // title_bar_into twin), the ladder law the ranked view rides.
    let mut bar = pooled_line();
    title_bar_into(
        "zyntralium eagle-eyes",
        border::frame_width(full_width),
        &mut bar,
    );
    lines.push(bar);
    let tier = plan_footer_tier(geo.height, 0);
    let census = FooterCensus {
        tier,
        grand: 0,
        peak_dl: 0,
        peak_ul: 0,
        packets: 0,
        cgroups: 0,
        identities_unresolved: false,
        uptime: Duration::ZERO,
    };
    // The band shape (night-engrave-monitor): the status strip and
    // its grid under the title — the first live frame's own chrome,
    // so the morph never shifts a rail — then the loading verdict
    // where the table's header will land, and the bottom band pinned
    // to the bottom.
    let body = super::FrameGeometry {
        width: super::stage::width(geo.width),
        height: geo.height,
    };
    if tier.top() > 0 {
        let mut strip = String::new();
        let strip_w = geo.width - super::stage::air(geo.width);
        super::strip::status_strip_into(&mut strip, &census, strip_w, None);
        lines.push(strip);
    }
    if tier.top() == 2 {
        lines.push(super::footer::grid_line(body.width));
    }
    lines.push(format!("  {}", grey("loading observer…")));
    let footer = build_grip_footer(&census, geo, interval, None);
    let footer_start = geo.height.saturating_sub(footer.len());
    while lines.len() < footer_start {
        lines.push(String::new());
    }
    lines.extend(footer);
    for line in lines.iter_mut().skip(1) {
        super::stage::pad(line, geo.width);
    }
    border::wrap(&mut lines, full_width);
    lines
}

// NIGHT-boost-25: the loading-frame pins live under the single
// test/ tree (cosmostrix Pattern C), #[path]-wired exactly like the
// eagle and footer pins.
#[cfg(test)]
#[path = "../../../test/ebpf/render/loading_tests.rs"]
mod loading_tests;

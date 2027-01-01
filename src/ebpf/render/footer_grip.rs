// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The band frame's bottom band (night-engrave-monitor, the Band
//! edition — the grip footer's builder re-cut): three rows at most,
//! each with one job — the key hints (the status line: the cadence,
//! the theme name, the six-key map), one row of air, and the
//! version stamp as the frame's last row (the owner's NIGHT-engrave-3
//! law: the build stamp lands as its own quiet paragraph and never
//! follows anything). The census family the engraved footer used to
//! spread over seven rows rides the TOP band's status strip now
//! (render/strip.rs), so the table keeps every row the paragraphs
//! cost; the limit suggestion the footer used to carry rides the
//! `--depth` report's act-on-this tail, where the copy-paste
//! commands already live.
//!
//! The compression ladder is the tier's: Compact drops the air,
//! Minimal and Tiny keep the hints alone (the quit key must ride
//! every height). Every row is a pooled line — the zero-heap law
//! the eagle frame's pins hold.

use super::footer::{FooterCensus, FooterTier, status_line_into};
use super::pooled_line;
use crate::output::signature_footer_into;
use std::time::Duration;

/// Assemble the bottom band (the owned form — the loading frame's
/// one-shot consumer).
#[must_use]
pub(super) fn build_grip_footer(
    census: &FooterCensus,
    geo: super::FrameGeometry,
    interval: Duration,
    top_name: Option<&str>,
) -> Vec<String> {
    let mut footer: Vec<String> = Vec::with_capacity(census.tier.lines());
    build_grip_footer_into(&mut footer, census, geo, interval, top_name);
    footer
}

/// The into-twin of [`build_grip_footer`]: the same bytes into the
/// caller's capacity-warm buffer (the eagle frame's retained block).
/// `footer` is cleared first: the builder owns the whole band. The
/// geometry and the consumer's name stay in the signature for the
/// call sites' shape — the bottom band reads neither (the strip
/// owns the census figures).
pub(super) fn build_grip_footer_into(
    footer: &mut Vec<String>,
    census: &FooterCensus,
    _geo: super::FrameGeometry,
    interval: Duration,
    _top_name: Option<&str>,
) {
    footer.clear();
    let tier = census.tier;
    // The key hints ride every tier: the quit key, the theme name,
    // the scroll and section arrows — the frame's legend, its only
    // home since the engrave-3 title trim.
    let mut line = pooled_line();
    status_line_into(interval, &mut line);
    footer.push(line);
    // The owner's gap above the copyright: one blank line of air,
    // the build stamp its own quiet paragraph (Full only — the first
    // row a shortening frame gives back).
    if tier == FooterTier::Full {
        footer.push(pooled_line());
    }
    // The version stamp: the frame's last row on every tier that has
    // room for it (Full and Compact); Minimal and Tiny spend the row
    // on the table instead.
    if matches!(tier, FooterTier::Full | FooterTier::Compact) {
        let mut line = pooled_line();
        line.push_str("  ");
        signature_footer_into(&mut line);
        footer.push(line);
    }
}

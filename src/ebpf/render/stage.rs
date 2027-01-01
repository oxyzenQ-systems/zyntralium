// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The band frame's stage (night-engrave-monitor, the Band
//! edition's width law): the frame's body — the status strip, the
//! ranked table, the docked panel, the bottom band — composes at a
//! FIXED content width and centers inside the frame the way the
//! title bar's own text already does. Below the stage width the
//! stage IS the frame (nothing changes for the classic 80x24 and
//! every narrower ladder rung); above it the label column stops
//! absorbing a wide terminal's spare columns — the layout audit's
//! finding 4 (night-cybermaster-4): at 200 columns a 13-character
//! name left 134 blank columns before its figures, a void inside
//! every row. The stage gives that air to both rails instead, as
//! two equal margins, and the table keeps one readable width.
//!
//! The zero-heap law holds at any width: the pad is an in-place
//! insert of a static space run into the pooled line (a line wider
//! than its warm capacity grows once during the pool's warm-up and
//! keeps that capacity — the same law every pooled row rides).

/// The stage's content width (the columns between the rails): the
/// quality rung's exact budget (rank 7, label 29, download 10,
/// upload 10, total 10, retrans 11, rtt 16, right gutter 2, plus
/// the five one-column separators) and a comfortable reading measure.
pub(super) const STAGE_W: usize = 100;

/// A static run of spaces the pad inserts from — never a fresh
/// allocation per row (the frame's zero-heap law).
const SPACES: &str = "                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                ";

/// The width the body composes at: the stage, or the frame's own
/// content width when the frame is narrower than the stage.
#[must_use]
pub(super) fn width(content_w: usize) -> usize {
    content_w.min(STAGE_W)
}

/// The stage's left air: the columns between the left rail's
/// gutter and the stage's first column (the right side takes the
/// remainder, so an odd spare column lands there — the left air is
/// the floor, the same rounding the centered titles take).
#[must_use]
pub(super) fn air(content_w: usize) -> usize {
    content_w.saturating_sub(STAGE_W) / 2
}

/// Seat one body line on the stage: the left air goes in front of
/// the line (outside any paint it carries — the rail wrap adds its
/// own), and the border's fit() pads the right side to the frame.
/// A frame at or below the stage width is untouched.
pub(super) fn pad(line: &mut String, content_w: usize) {
    let air = air(content_w);
    if air == 0 {
        return;
    }
    if air <= SPACES.len() {
        line.insert_str(0, &SPACES[..air]);
    } else {
        // A frame wider than the static run: the same insert, one
        // column at a time — still no allocation beyond the line's
        // own capacity.
        for _ in 0..air {
            line.insert(0, ' ');
        }
    }
}

#[cfg(test)]
#[path = "../../../test/ebpf/render/stage_tests.rs"]
mod stage_tests;

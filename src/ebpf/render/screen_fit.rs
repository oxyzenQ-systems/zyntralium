// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Screen-fit awareness (night-cybermaster-3): the live monitor knows
//! how small its screen is and says so, in two tiers the owner set:
//!
//! - **Medium** — the screen is under the 900x600 px minimum: one
//!   warn-colored notice under the title bar names the measured size
//!   and the minimum. The board stays readable; the notice is the
//!   nudge.
//! - **Small** — the screen is under 700x400 px: a small floating
//!   window in the center of the frame, "ups the screen, too small",
//!   with the measured size beneath it, both lines centered in the
//!   window. At this size the board's rows
//!   and footer are already collapsing into each other, so the warning
//!   outranks the content for five rows.
//!
//! The unit is the pixel, the unit a screen is sized in. A terminal
//! reports its size in CELLS and may report pixels too (the
//! `ws_xpixel`/`ws_ypixel` pair of the same ioctl); reported pixels are
//! used verbatim, and a terminal that reports none is measured through
//! the nominal 9x18 px cell (the common 12-pt monospace cell) so the
//! rule still has a meaning on it. Every message carries both units,
//! so the reader sees exactly what was measured.
//!
//! The measurement is recorded once per frame by the probe path
//! ([`super::render_eagle_eyes`]) in a thread-local — the same
//! process-local shape the active theme rides — and the composers read
//! it; the size-injectable `_at` cores never probe, so contract pins
//! stay deterministic (a pin sets the state through [`record`] when it
//! wants to pin a tier). The overlay and the notice write into pooled
//! lines only: the zero-heap law holds on every tier.

use std::cell::Cell;
use std::fmt::Write as _;

use crate::output::display_width;
use crate::output::theme::{self, Slot};

use super::pool::{fit_in_place, pooled_line, recycle_line};

/// The standard minimum: under this, the medium notice rides.
pub(crate) const MEDIUM_MIN_PX: (u32, u32) = (900, 600);
/// Under this, the floating window rides.
pub(crate) const SMALL_PX: (u32, u32) = (700, 400);
/// The nominal cell for a terminal that reports no pixel size.
const NOMINAL_CELL_PX: (u32, u32) = (9, 18);
/// The floating window's height in rows (border, air, message,
/// detail, border).
const WINDOW_ROWS: usize = 5;

/// The owner's wording for the floating window.
pub(crate) const SMALL_MESSAGE: &str = "ups the screen, too small";

/// The fit tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenFit {
    /// At or above the minimum.
    Ok,
    /// Under the 900x600 px minimum.
    Medium,
    /// Under the 700x400 px line.
    Small,
}

#[derive(Clone, Copy)]
struct Measured {
    fit: ScreenFit,
    px: (u32, u32),
    cells: (u16, u16),
}

thread_local! {
    static MEASURED: Cell<Measured> = const {
        Cell::new(Measured {
            fit: ScreenFit::Ok,
            px: (0, 0),
            cells: (0, 0),
        })
    };
}

/// Classify a screen: the tier and the pixel size it was judged on.
/// Either dimension under the smaller line is Small; else either
/// dimension under the minimum is Medium; else Ok.
pub(crate) fn classify(
    cols: u16,
    rows: u16,
    reported: Option<(u32, u32)>,
) -> (ScreenFit, (u32, u32)) {
    let px = match reported {
        Some((w, h)) if w > 0 && h > 0 => (w, h),
        _ => (
            u32::from(cols) * NOMINAL_CELL_PX.0,
            u32::from(rows) * NOMINAL_CELL_PX.1,
        ),
    };
    let under = |line: (u32, u32)| px.0 < line.0 || px.1 < line.1;
    let fit = if under(SMALL_PX) {
        ScreenFit::Small
    } else if under(MEDIUM_MIN_PX) {
        ScreenFit::Medium
    } else {
        ScreenFit::Ok
    };
    (fit, px)
}

/// Record one frame's measurement (the probe path's call).
pub(crate) fn record(cols: u16, rows: u16, reported: Option<(u32, u32)>) {
    let (fit, px) = classify(cols, rows, reported);
    MEASURED.with(|m| {
        m.set(Measured {
            fit,
            px,
            cells: (cols, rows),
        })
    });
}

/// The current tier (the pins' read).
#[cfg(test)]
pub(crate) fn fit() -> ScreenFit {
    MEASURED.with(|m| m.get().fit)
}

/// The medium tier's notice (a pooled line), None on the other tiers:
/// `screen 864x544 px (96x30) is under the 900x600 minimum`.
pub(crate) fn medium_notice_line() -> Option<String> {
    MEASURED.with(|m| {
        let measured = m.get();
        if measured.fit != ScreenFit::Medium {
            return None;
        }
        let mut line = pooled_line();
        line.push_str("  ");
        line.push_str(theme::escape(Slot::Warn, false));
        let _ = write!(
            line,
            "screen {}x{} px ({}x{}) is under the {}x{} minimum",
            measured.px.0,
            measured.px.1,
            measured.cells.0,
            measured.cells.1,
            MEDIUM_MIN_PX.0,
            MEDIUM_MIN_PX.1
        );
        line.push_str(crate::output::reset());
        Some(line)
    })
}

/// One row of the floating window.
enum WindowRow<'a> {
    Border(char, char),
    Blank,
    Text(&'a str, bool),
}

/// Overlay the floating window on the Small tier: five centered rows,
/// each written INSIDE the frame's rails — the segment between the
/// left and the right rail is replaced, the rails and everything
/// outside them stay. `content_w` is the wrapped frame's inner width
/// (border::content_width of the frame's width): the rows carry color
/// escapes, so their width is read from the geometry, never counted
/// off the bytes. A frame under five rows, or a row without two rails
/// or without room for the box, is left alone: the window never breaks
/// a frame it cannot fit.
pub(crate) fn overlay_small_screen(lines: &mut [String], content_w: usize) {
    let measured = MEASURED.with(|m| m.get());
    if measured.fit != ScreenFit::Small || lines.len() < WINDOW_ROWS {
        return;
    }
    let top = (lines.len() - WINDOW_ROWS) / 2;
    let mut detail = pooled_line();
    let _ = write!(
        detail,
        "{}x{} px ({}x{}) is under {}x{}",
        measured.px.0, measured.px.1, measured.cells.0, measured.cells.1, SMALL_PX.0, SMALL_PX.1
    );
    for (k, row) in lines.iter_mut().skip(top).take(WINDOW_ROWS).enumerate() {
        let content = if k == 0 {
            WindowRow::Border('╭', '╮')
        } else if k == WINDOW_ROWS - 1 {
            WindowRow::Border('╰', '╯')
        } else if k == 1 {
            WindowRow::Blank
        } else if k == 2 {
            WindowRow::Text(SMALL_MESSAGE, true)
        } else {
            WindowRow::Text(&detail, false)
        };
        draw_window_row(row, content, content_w);
    }
    recycle_line(detail);
}

/// The inner segment of a wrapped frame row: the byte range between
/// the left rail (the first `│`, kept in the prefix) and the right
/// rail (the last `│` together with the escape that colors it, kept
/// in the suffix). None when the row does not carry both rails.
fn inner_segment(row: &str) -> Option<(usize, usize)> {
    let left = row.find('│')? + '│'.len_utf8();
    let right_char = row.rfind('│')?;
    if right_char < left {
        return None;
    }
    // The right rail's color escape (if any) belongs to the suffix.
    let mut suffix = right_char;
    if let Some(esc) = row[..right_char].rfind('\x1b')
        && row[esc..right_char].ends_with('m')
        && row[esc + 1..right_char]
            .strip_prefix('[')
            .is_some_and(|body| body.chars().all(|c| c.is_ascii_digit() || c == ';'))
    {
        suffix = esc;
    }
    Some((left, suffix))
}

/// Rewrite one frame row's inner segment as one row of the window.
/// The new row is composed in a pooled scratch and swapped in, and the
/// spent row returns to the pool — the overlay moves no line out of
/// the population.
fn draw_window_row(row: &mut String, content: WindowRow<'_>, inner: usize) {
    let Some((left, suffix)) = inner_segment(row) else {
        return;
    };
    // Two margin columns a side; the box needs its two rails at least.
    let Some(box_w) = inner.checked_sub(4).filter(|w| *w >= 2) else {
        return;
    };
    let interior = box_w - 2;

    let mut out = pooled_line();
    out.push_str(&row[..left]);
    out.push_str(crate::output::reset());
    out.push_str("  ");
    match content {
        WindowRow::Border(open, close) => {
            out.push_str(theme::escape(Slot::Hot, false));
            out.push(open);
            out.extend(std::iter::repeat_n('─', box_w - 2));
            out.push(close);
        }
        WindowRow::Blank => {
            out.push_str(theme::escape(Slot::Hot, false));
            out.push('│');
            out.extend(std::iter::repeat_n(' ', box_w - 2));
            out.push('│');
        }
        WindowRow::Text(message, loud) => {
            // The message fitted to the box interior first (into a
            // pooled scratch), then written between the box rails.
            let mut text = pooled_line();
            text.push_str(message);
            // One column of air a side where the box can spare it.
            fit_in_place(&mut text, interior.saturating_sub(2).max(1));
            // Centered in the box's interior (night-cybermaster-4: the
            // owner's reading — a warning sits in the middle, never at
            // the left edge); an odd remainder gives the extra column
            // to the right.
            let body = display_width(&text);
            let lead = (interior - body) / 2;
            let trail = interior - body - lead;
            out.push_str(theme::escape(Slot::Hot, false));
            out.push('│');
            out.extend(std::iter::repeat_n(' ', lead));
            out.push_str(theme::escape(Slot::Hot, loud));
            out.push_str(&text);
            out.push_str(crate::output::reset());
            out.extend(std::iter::repeat_n(' ', trail));
            out.push('│');
            recycle_line(text);
        }
    }
    out.push_str(crate::output::reset());
    out.push_str("  ");
    out.push_str(&row[suffix..]);
    let spent = std::mem::replace(row, out);
    recycle_line(spent);
}

#[cfg(test)]
#[path = "../../../test/ebpf/render/screen_fit_tests.rs"]
mod screen_fit_tests;

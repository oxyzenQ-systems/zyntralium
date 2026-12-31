// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Pins for the screen-fit tiers (night-cybermaster-3): the two
//! threshold lines the owner set, the nominal-cell fallback for a
//! terminal that reports no pixels, the medium notice's text and
//! seat, the floating window's geometry (inner segments replaced,
//! rails kept, every row's width preserved, the window centered), the
//! frames it must leave alone, and the zero-heap law on both tiers.
//! Wired into `src/ebpf/render/screen_fit.rs` via #[path]
//! (cosmostrix Pattern C).

use super::*;
use crate::output::display_width;

const INNER: usize = 74;

/// A wrapped frame row as border::wrap shapes it: a space, the left
/// rail (with its color escape), the content, the right rail (with its
/// color escape).
fn wrapped(content: &str) -> String {
    format!(" \x1b[38;2;1;2;3m│\x1b[0m{content}\x1b[38;2;1;2;3m│")
}

fn ten_rows() -> Vec<String> {
    (0..10).map(|_| wrapped(&"x".repeat(INNER))).collect()
}

/// The visible width of a row: its escapes stripped first (the width
/// tables count bytes, and a wrapped row carries color escapes).
fn plain(row: &str) -> String {
    let mut out = String::new();
    let mut chars = row.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for e in chars.by_ref() {
                if e == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn plain_width(row: &str) -> usize {
    display_width(&plain(row))
}

#[test]
fn reported_pixels_judge_the_two_lines() {
    assert_eq!(classify(0, 0, Some((900, 600))).0, ScreenFit::Ok);
    assert_eq!(classify(0, 0, Some((1920, 1080))).0, ScreenFit::Ok);
    assert_eq!(classify(0, 0, Some((899, 600))).0, ScreenFit::Medium);
    assert_eq!(classify(0, 0, Some((900, 599))).0, ScreenFit::Medium);
    assert_eq!(classify(0, 0, Some((700, 400))).0, ScreenFit::Medium);
    assert_eq!(classify(0, 0, Some((699, 400))).0, ScreenFit::Small);
    assert_eq!(classify(0, 0, Some((700, 399))).0, ScreenFit::Small);
    // The judged size is the reported one, verbatim.
    assert_eq!(classify(0, 0, Some((1234, 567))).1, (1234, 567));
}

#[test]
fn a_terminal_without_pixels_is_measured_through_the_nominal_cell() {
    // 100x34 cells x 9x18 px = 900x612 px: at the minimum.
    assert_eq!(classify(100, 34, None).0, ScreenFit::Ok);
    assert_eq!(classify(100, 34, None).1, (900, 612));
    // 99x33 cells = 891x594 px: under the minimum, not under the line.
    assert_eq!(classify(99, 33, None).0, ScreenFit::Medium);
    // 77x22 cells = 693x396 px: under the line.
    assert_eq!(classify(77, 22, None).0, ScreenFit::Small);
    // A zero report is no report.
    assert_eq!(classify(100, 34, Some((0, 0))), classify(100, 34, None));
}

#[test]
fn the_medium_notice_rides_the_medium_tier_alone() {
    record(96, 30, Some((864, 544)));
    assert_eq!(fit(), ScreenFit::Medium);
    let notice = medium_notice_line().expect("the medium tier carries the notice");
    assert!(
        plain(&notice).contains("screen 864x544 px (96x30) is under the 900x600 minimum"),
        "{notice}"
    );
    assert!(
        notice.starts_with("  "),
        "the notice indents like the title block: {notice}"
    );

    record(96, 30, Some((1920, 1080)));
    assert!(
        medium_notice_line().is_none(),
        "a fitting screen carries no notice"
    );
    record(60, 20, Some((640, 360)));
    assert!(
        medium_notice_line().is_none(),
        "the small tier speaks through the window, not the notice"
    );
    record(96, 30, Some((1920, 1080)));
}

#[test]
fn the_small_window_replaces_inner_segments_and_keeps_the_rails() {
    record(70, 20, Some((640, 360)));
    let mut lines = ten_rows();
    let widths: Vec<usize> = lines.iter().map(|l| plain_width(l)).collect();
    let untouched_before = lines[0].clone();
    let untouched_after = lines[9].clone();

    overlay_small_screen(&mut lines, INNER);

    assert_eq!(lines.len(), 10, "the window moves no row");
    assert_eq!(lines[0], untouched_before, "the rows above the window stay");
    assert_eq!(lines[9], untouched_after, "the rows below the window stay");
    // Five centered rows: (10 - 5) / 2 = row 2 through row 6.
    for (k, row) in lines.iter().enumerate().skip(2).take(WINDOW_ROWS) {
        assert_eq!(
            plain_width(row),
            widths[k],
            "row {k} keeps its width: {row}"
        );
        assert!(row.ends_with('│'), "row {k} keeps its right rail: {row}");
    }
    assert!(
        lines[2].contains('╭') && lines[2].contains('╮'),
        "{}",
        lines[2]
    );
    assert!(
        lines[6].contains('╰') && lines[6].contains('╯'),
        "{}",
        lines[6]
    );
    assert!(
        plain(&lines[4]).contains(SMALL_MESSAGE),
        "the owner's wording rides the window's center: {}",
        lines[4]
    );
    assert!(
        plain(&lines[5]).contains("640x360 px (70x20) is under 700x400"),
        "the measured size rides beneath it: {}",
        lines[5]
    );
    // Both text lines sit in the middle of the box's interior: the
    // columns between the box's left rail and the message and the
    // columns between the message and the box's right rail differ by
    // at most one.
    for (row, message) in [
        (&lines[4], SMALL_MESSAGE),
        (&lines[5], "640x360 px (70x20) is under 700x400"),
    ] {
        let chars: Vec<char> = plain(row).chars().collect();
        let rails: Vec<usize> = (0..chars.len()).filter(|&i| chars[i] == '│').collect();
        let (box_left, box_right) = (rails[1], rails[2]);
        let text = plain(row);
        let start = text[..text.find(message).unwrap()].chars().count();
        let before = start - box_left - 1;
        let after = box_right - (start + message.chars().count()) - 1;
        assert!(
            before.abs_diff(after) <= 1,
            "{message:?} must be centered: {before} columns before, {after} after: {}",
            plain(row)
        );
    }
    // Centered, in character positions (the rows carry multi-byte
    // rails): the box starts at the same column on every window row and
    // ends at the same column on the border and the text rows.
    let col = |row: &str, c: char| plain(row).chars().position(|x| x == c);
    let left = col(&lines[2], '╭').unwrap();
    // The text rows carry the frame's left rail first: the box rail is
    // their second `│`.
    let second_rail = |row: &str| {
        let chars: Vec<char> = plain(row).chars().collect();
        (0..chars.len()).filter(|&i| chars[i] == '│').nth(1)
    };
    assert_eq!(
        second_rail(&lines[3]),
        Some(left),
        "the blank row's box rail"
    );
    assert_eq!(
        second_rail(&lines[4]),
        Some(left),
        "the message row's box rail"
    );
    let box_right = col(&lines[2], '╮').unwrap();
    let chars: Vec<char> = plain(&lines[4]).chars().collect();
    let text_rail = (0..chars.len() - 1)
        .rev()
        .find(|&i| chars[i] == '│')
        .unwrap();
    assert_eq!(
        text_rail, box_right,
        "the text row's box rail sits under the border's corner"
    );
    assert_eq!(
        box_right - left + 1,
        INNER - 4,
        "the box spans the inner width minus the margins"
    );

    record(96, 30, Some((1920, 1080)));
}

#[test]
fn the_small_window_leaves_alone_what_it_cannot_fit() {
    record(70, 20, Some((640, 360)));
    // A frame under five rows.
    let mut short = ten_rows();
    short.truncate(4);
    let before = short.clone();
    overlay_small_screen(&mut short, INNER);
    assert_eq!(short, before, "a four-row frame is left alone");
    // A row without two rails.
    let mut bare = vec![
        "no rails here".to_string(),
        " │ only one rail".to_string(),
        wrapped(&"x".repeat(INNER)),
        wrapped(&"x".repeat(INNER)),
        wrapped(&"x".repeat(INNER)),
        wrapped(&"x".repeat(INNER)),
        wrapped(&"x".repeat(INNER)),
    ];
    let before = bare.clone();
    overlay_small_screen(&mut bare, INNER);
    assert_eq!(bare[0], before[0], "a row without rails is left alone");
    assert_eq!(bare[1], before[1], "a row with one rail is left alone");
    // A frame too narrow for the box (inner width under six).
    let mut narrow = ten_rows();
    let before = narrow.clone();
    overlay_small_screen(&mut narrow, 5);
    assert_eq!(
        narrow, before,
        "a frame too narrow for the box is left alone"
    );
    // A frame off the small tier.
    record(96, 30, Some((1920, 1080)));
    let mut fitting = ten_rows();
    let before = fitting.clone();
    overlay_small_screen(&mut fitting, INNER);
    assert_eq!(fitting, before, "a fitting screen draws no window");
}

#[test]
fn a_long_message_is_fitted_to_the_box_never_past_the_rail() {
    record(70, 20, Some((640, 360)));
    // Rows ten columns wide inside the rails: the box is six columns,
    // its interior two, so the message is cut to the ellipsis.
    let mut lines: Vec<String> = (0..10).map(|_| wrapped(&"x".repeat(10))).collect();
    let widths: Vec<usize> = lines.iter().map(|l| plain_width(l)).collect();
    overlay_small_screen(&mut lines, 10);
    for (k, row) in lines.iter().enumerate() {
        assert_eq!(
            plain_width(row),
            widths[k],
            "row {k} keeps its width: {row}"
        );
        assert!(row.ends_with('│'), "row {k} keeps its right rail: {row}");
    }
    assert!(
        plain(&lines[4]).contains('…'),
        "the cut message carries the ellipsis: {}",
        lines[4]
    );
    record(96, 30, Some((1920, 1080)));
}

#[test]
fn both_tiers_hold_the_zero_heap_law() {
    use super::super::{alloc_lens, pooled_line, recycle_frame_lines};

    // Retained vectors and pooled rows only: nothing in the counted
    // round may own a fresh allocation but the pool itself.
    let mut medium: Vec<String> = Vec::new();
    let mut small: Vec<String> = Vec::new();
    let mut round = || {
        record(96, 30, Some((864, 544)));
        if let Some(line) = medium_notice_line() {
            medium.push(line);
        }
        recycle_frame_lines(&mut medium);
        record(70, 20, Some((640, 360)));
        for _ in 0..10 {
            let mut row = pooled_line();
            row.push_str(" \x1b[38;2;1;2;3m│\x1b[0m");
            row.extend(std::iter::repeat_n('x', INNER));
            row.push_str("\x1b[38;2;1;2;3m│");
            small.push(row);
        }
        overlay_small_screen(&mut small, INNER);
        recycle_frame_lines(&mut small);
    };
    // Warm the pool through both shapes until a round carves nothing
    // (the population settles after a few rounds), then count one more.
    let mut settled = false;
    for _ in 0..32 {
        let before = alloc_lens::count();
        round();
        settled = alloc_lens::count() == before;
        if settled {
            break;
        }
    }
    assert!(settled, "the pool never settled over 32 warm-up rounds");
    let before = alloc_lens::count();
    round();
    assert_eq!(
        alloc_lens::count() - before,
        0,
        "the window and the notice write into pooled lines only"
    );
    record(96, 30, Some((1920, 1080)));
}

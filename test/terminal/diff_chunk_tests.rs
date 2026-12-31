// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The chunk-boundary blink pin (night-cybermaster-2): the diff
//! engine's reset emission — the first frame and every resize — is
//! replayed through the mini terminal with the stream cut at EVERY
//! byte position, the way a pty hands a real terminal whatever its
//! read buffer holds. At every cut, the mid-flight screen must still
//! show every row that is content BEFORE the frame and AFTER it (a
//! frame may blank a row or fill one — that is its own content; a
//! doubly-live row seen blank in between is an erase landing ahead
//! of its rewrite: the flash the owner sees on a resize).
//!
//! Why a pin and not a review: before this night the reset erased
//! the screen BEFORE rewriting it (`ESC[H` `ESC[J`, then every
//! row), and a cut right after that erase showed an empty screen
//! until the rows arrived — the same blank window NIGHT-hunt-26
//! closed for the guard repaint and left open for "true resets
//! (an unknown screen needs it)". The screen does need the erase;
//! it does not need it FIRST. The reset now writes every row and
//! erases only below the frame, after the rewrite, so no cut can
//! show fewer rows than the screen already held.

use super::miniterm::MiniTerm;
use super::*;

/// Replay `stream` onto a copy of `before` cut at every byte
/// position. Each cut's mid-flight screen must still show every row
/// that is content before AND after the frame (the doubly-live
/// floor), and the completed replay must equal the whole-stream
/// replay.
fn assert_no_blank_window(before: &MiniTerm, stream: &[u8]) {
    let mut whole = before.clone();
    whole.apply(stream);
    let floor = MiniTerm::jointly_nonblank(before, &whole);
    for cut in 0..=stream.len() {
        let mut split = before.clone();
        split.apply(&stream[..cut]);
        let mid = split.nonblank();
        split.apply(&stream[cut..]);
        assert_eq!(
            split.rows, whole.rows,
            "a read cut at byte {cut} changed the final screen"
        );
        assert!(
            mid >= floor,
            "blank window at read cut {cut}: {mid} row(s) shown mid-flight, \
             {floor} row(s) are content before and after the frame ({stream:?})"
        );
    }
}

/// A frame of `rows` numbered lines.
fn frame(rows: usize, flavor: usize) -> Vec<String> {
    (0..rows).map(|r| format!("{flavor:>2} row {r}")).collect()
}

fn emit(screen: &mut DiffScreen, width: usize, height: usize, lines: Vec<String>) -> Vec<u8> {
    let mut sink = Vec::new();
    screen.emit_at(width, height, &mut lines.clone(), &mut sink);
    sink
}

/// Paint `lines` at `width` x `height` and return the screen a
/// terminal holds afterwards (the stable "before" of the next frame).
fn painted(width: usize, height: usize, lines: Vec<String>) -> MiniTerm {
    let mut term = MiniTerm::new(height);
    let mut screen = DiffScreen::new();
    term.apply(&emit(&mut screen, width, height, lines));
    term
}

/// The first frame over an unknown screen: the reset still clears
/// everything below the frame, and no cut blanks what is already up.
#[test]
fn first_frame_reset_never_shows_a_blank_window() {
    let stream = emit(&mut DiffScreen::new(), 80, 24, frame(12, 1));
    assert_eq!(&stream[..3], b"\x1b[H", "the reset still starts at home");
    assert_eq!(
        &stream[stream.len() - 3..],
        b"\x1b[J",
        "and still erases below the frame"
    );
    assert_no_blank_window(&MiniTerm::new(24), &stream);
}

/// The resize reset (the owner's case): a wider terminal repaints
/// in full, and no read cut shows fewer rows than the screen held.
#[test]
fn width_change_reset_never_shows_a_blank_window() {
    let before = painted(80, 24, frame(12, 1));
    let mut screen = DiffScreen::new();
    emit(&mut screen, 80, 24, frame(12, 1));
    let stream = emit(&mut screen, 120, 24, frame(12, 2));

    assert!(
        stream.windows(3).any(|w| w == b"\x1b[J"),
        "a true reset keeps its erase"
    );
    assert_no_blank_window(&before, &stream);
}

/// A resize that also SHRINKS the frame: the rows below the new
/// frame are erased after the rewrite, never before it.
#[test]
fn shrinking_resize_reset_erases_below_after_the_rewrite() {
    let before = painted(80, 30, frame(20, 1));
    let mut screen = DiffScreen::new();
    emit(&mut screen, 80, 30, frame(20, 1));
    let stream = emit(&mut screen, 100, 30, frame(8, 2));

    assert_eq!(
        &stream[stream.len() - 3..],
        b"\x1b[J",
        "the tail erase closes the stream"
    );
    assert_no_blank_window(&before, &stream);
}

/// A resize that GROWS the frame past the old one: every new row
/// lands before anything is erased, so the screen only ever fills.
#[test]
fn growing_resize_reset_fills_before_it_clears() {
    let before = painted(80, 30, frame(5, 1));
    let mut screen = DiffScreen::new();
    emit(&mut screen, 80, 30, frame(5, 1));
    let stream = emit(&mut screen, 100, 30, frame(20, 2));

    assert_no_blank_window(&before, &stream);
}

/// The tall regime's reset (frame meets the terminal height): every
/// row of the screen is rewritten, so no cell can survive to need
/// an erase — the stream carries none.
#[test]
fn tall_resize_reset_rewrites_every_row_and_carries_no_erase() {
    let before = painted(80, 12, frame(12, 1));
    let mut screen = DiffScreen::new();
    emit(&mut screen, 80, 12, frame(12, 1));
    let stream = emit(&mut screen, 100, 12, frame(12, 2));

    assert!(
        !stream.windows(3).any(|w| w == b"\x1b[J"),
        "a full-height rewrite leaves no row to erase ({stream:?})"
    );
    assert_no_blank_window(&before, &stream);
}

/// An empty frame over a painted screen (the cleared-board edge):
/// the whole screen is "below the frame" and is erased after the
/// (empty) rewrite — no doubly-live row exists, so no cut can show
/// a blank window; the screen simply empties, and ends empty.
#[test]
fn empty_frame_reset_clears_without_a_blank_window() {
    let before = painted(80, 24, frame(12, 1));
    let mut screen = DiffScreen::new();
    emit(&mut screen, 80, 24, frame(12, 1));
    let stream = emit(&mut screen, 120, 24, Vec::new());

    // The shrunken frame takes the tail-clear form: positioned on
    // the first row below the (empty) frame, then erase-below.
    assert_eq!(
        stream, b"\x1b[H\x1b[1;1H\x1b[J",
        "home, then the whole-screen erase"
    );
    let mut after = before.clone();
    after.apply(&stream);
    assert_eq!(after.nonblank(), 0, "the painted screen is cleared");
    assert_no_blank_window(&before, &stream);
}

/// The model itself: a multi-byte glyph and an escape sequence
/// split across two reads reassemble exactly (the split replay is
/// only evidence if the model is honest about chunked delivery).
#[test]
fn miniterm_reassembles_a_split_glyph_and_a_split_escape() {
    // Three ASCII letters + one two-byte Latin-1 glyph (U+00E9) +
    // erase-EOL + LF + one three-byte CJK ideograph (U+4E2D) +
    // MoveTo row 2: a split glyph of either width and an escape,
    // each cut somewhere by the loop below.
    let stream = &b"xab\xC3\xA9\x1b[K\n\xE4\xB8\xAD\x1b[2;1H"[..];
    let mut whole = MiniTerm::new(4);
    whole.apply(stream);
    assert_eq!(whole.rows[0], "xab\u{e9}");
    assert_eq!(whole.rows[1], "\u{4e2d}");

    for cut in 0..=stream.len() {
        let mut split = MiniTerm::new(4);
        split.apply(&stream[..cut]);
        split.apply(&stream[cut..]);
        assert_eq!(split.rows, whole.rows, "read cut at byte {cut}");
    }
}

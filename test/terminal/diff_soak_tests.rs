// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The wild-resize + churn ghost-cell soak (night-netrunner-1 phase
//! 3, the Eagle-Eyes depthbore audit's endurance evidence): a mini
//! terminal model replays every byte stream the diff engine emits
//! across a seeded random session — 20,000 frames of churn, idle,
//! grow, shrink, and violent geometry flips (5 <-> 200 rows, the
//! "terminal resizes wildly" rubric shape) — and after EVERY frame
//! asserts the model's screen equals the frame: no ghost rows, no
//! stale cells, no content the engine forgot it painted.
//!
//! The model lives in the sibling `miniterm` module (moved there
//! verbatim at night-cybermaster-2 so the chunk-boundary blink pin
//! replays the same screen). Content always arrives at column 1 (the
//! engine only ever positions at column 1 and advances rows with LF),
//! so the model replaces the row wholesale on each content pass and
//! EOL is the no-op confirmation. A deviation between model and frame
//! after any emit is a ghost cell by definition — the audit's failure
//! shape — and the soak fails with the frame number and the first
//! differing row.
//!
//! Since night-cybermaster-2 every frame ALSO replays once through a
//! split pty read (the stream cut where the chunk-boundary pin says
//! a blank window would show), asserting the same screen and the
//! blink law — no row that is content before and after the frame is
//! ever blank in between: the endurance evidence covers the chunked
//! delivery a real terminal sees, not only the whole-stream ideal.

use super::miniterm::{MiniTerm, churn_frame};
use super::*;

/// The soak: 20,000 frames (about 5.5 hours of wall clock at the
/// monitor's 1s cadence) across wild geometry, asserting the model
/// after every single emit. Any panic inside emit_at (an index, an
/// underflow on the shrink path) fails the test the same way.
// The Miri admission law (scripts/lib/miri.sh): an endurance soak is a
// burden shape the interpreter never walks — 20,000 frames under
// miri outlast the lane's whole budget — so the soak is ignored there
// and named, never silently skipped; the differ's pins are interpreted.
#[cfg_attr(miri, ignore)]
#[test]
fn wild_resize_and_churn_soak_leaves_no_ghost_cells() {
    let mut lcg: u64 = 0x5e17_0001; // netrunner-1's seed
    let mut screen = DiffScreen::new();
    let mut prev: Vec<String> = Vec::new();
    let mut frame_no = 0usize;
    let mut term = MiniTerm::new(24);
    for frame in 0..20_000 {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        // The geometry: mostly calm 24-row terminals, with bursts of
        // wild flips (the rubric's "resizes wildly" shape) every
        // 97th frame and a slow drift the rest of the time. Every
        // other flip also moves the WIDTH (night-cybermaster-2), so
        // the engine's resize reset rides the endurance soak too.
        let height = if frame % 97 == 0 {
            if frame % 194 == 0 { 5 } else { 200 }
        } else {
            20 + ((lcg >> 40) % 12) as usize
        };
        let width = if frame % 97 == 0 && frame % 194 != 0 {
            120
        } else {
            80
        };
        // Frame content: 1..=60 rows, mostly the churn shape, with
        // idle frames (identical content) every 11th.
        let rows = 1 + ((lcg >> 45) % 60) as usize;
        let lines = if frame % 11 == 0 && !prev.is_empty() {
            prev[..prev.len().min(rows)].to_vec()
        } else {
            churn_frame(&mut lcg, rows, &prev)
        };

        let mut sink = Vec::new();
        screen.emit_at(width, height, &mut lines.clone(), &mut sink);
        frame_no = frame;
        // One PERSISTENT model across the whole session — a sparse
        // frame's clean rows are only clean because the real screen
        // already holds them, so the model must hold them too.
        let before_frame = term.clone();
        term.resize(height);
        term.apply(&sink);
        if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            term.assert_matches(&lines, height);
        })) {
            eprintln!(
                "FRAME {frame}: height {height}, rows {}, prev_rows {}, \
                 emitted {} bytes",
                lines.len(),
                prev.len(),
                sink.len()
            );
            std::panic::resume_unwind(e);
        }
        // The chunked replay (night-cybermaster-2): the same stream
        // delivered in two reads, cut at a seeded position, must land
        // the same screen — and no row that is content before AND
        // after the frame may be blank in between (the blank-window
        // law).
        if !sink.is_empty() {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let cut = ((lcg >> 33) as usize) % (sink.len() + 1);
            // The replay starts from the screen the terminal held
            // BEFORE this frame: a sparse stream carries only the
            // dirty rows, so the clean ones must already be there.
            let mut stable_before = before_frame.clone();
            stable_before.resize(height);
            let mut split = stable_before.clone();
            split.apply(&sink[..cut]);
            let mid = split.nonblank();
            split.apply(&sink[cut..]);
            assert_eq!(
                split.rows, term.rows,
                "FRAME {frame}: a read cut at byte {cut} changed the final screen"
            );
            let floor = MiniTerm::jointly_nonblank(&stable_before, &split);
            assert!(
                mid >= floor,
                "FRAME {frame}: blank window at read cut {cut} — {mid} rows shown, \
                 {floor} rows are content before and after the frame"
            );
        }
        prev = lines;
    }
    assert_eq!(frame_no, 19_999, "the soak ran to its last frame");
}

/// The resize-in-flight guard beat: force_repaint stands down when
/// the probed width moved since the last render (the tall-regime
/// scroll hazard) — pinned at the soak level by replaying guard
/// beats between renders and re-asserting the model.
// The same admission law as the soak above: 4,000 interpreted frames
// are a burden shape, ignored under miri and named here.
#[cfg_attr(miri, ignore)]
#[test]
fn guard_beats_between_wild_renders_never_ghost() {
    let mut lcg: u64 = 0x5e17_0002;
    let mut screen = DiffScreen::new();
    let mut prev: Vec<String> = Vec::new();
    let mut term = MiniTerm::new(24);
    for _frame in 0..4_000 {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let height = 12 + ((lcg >> 40) % 30) as usize;
        let rows = 1 + ((lcg >> 45) % 40) as usize;
        let lines = churn_frame(&mut lcg, rows, &prev);
        let mut sink = Vec::new();
        screen.emit_at(80, height, &mut lines.clone(), &mut sink);
        term.resize(height);
        term.apply(&sink);
        term.assert_matches(&lines, height);
        // Two guard beats between renders (the 100ms cadence riding
        // a 50ms wake): the whole-frame rewrite must leave the model
        // exactly on the frame, never a stale or erased state.
        for _ in 0..2 {
            let mut gsink = Vec::new();
            screen.force_repaint_at(80, height, &mut lines.clone(), &mut gsink);
            term.apply(&gsink);
            term.assert_matches(&lines, height);
        }
        prev = lines;
    }
}

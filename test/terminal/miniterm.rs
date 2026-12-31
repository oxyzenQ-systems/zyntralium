// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The mini terminal model the diff engine's replay pins share
//! (night-cybermaster-2: moved verbatim out of diff_soak_tests.rs,
//! where night-netrunner-1 first wrote it, so the chunk-boundary
//! blink pin beside it can replay the same screen — one model, two
//! contracts, the engine's emission grammar stated once).
//!
//! The model implements exactly the emission grammar the engine
//! owns (diff.rs): HOME (`ESC[H`), MoveTo (`ESC[{r};1H`), erase
//! below (`ESC[J`), erase EOL (`ESC[K`), LF, and content bytes.
//! Content always arrives at column 1 (the engine only ever
//! positions at column 1 and advances rows with LF), so the model
//! replaces the row wholesale on each content pass and EOL is the
//! no-op confirmation.
//!
//! Chunk boundaries: a real terminal never sees a frame as one
//! piece — the pty hands it whatever its read buffer holds, and an
//! escape sequence can straddle two reads. `apply` is therefore
//! callable with ANY split of a stream: an incomplete trailing
//! sequence waits in `pending` until the next chunk completes it,
//! exactly as a terminal's parser holds a partial CSI.

use std::fmt::Write as _;

/// The mini terminal: a fixed-height screen of rows, a cursor row,
/// and the current content pass (everything written since the last
/// positioning byte).
#[derive(Clone)]
pub(super) struct MiniTerm {
    height: usize,
    pub(super) rows: Vec<String>,
    cursor: usize,
    current: String,
    /// The tail of an escape sequence a chunk boundary split
    /// (night-cybermaster-2): held until the next `apply` completes
    /// it. Empty whenever a whole stream arrives in one call.
    pending: Vec<u8>,
}

/// One CSI sequence of the engine's grammar, parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Csi {
    Home,
    EraseBelow,
    EraseEol,
    /// MoveTo row (1-based, the engine's only positioned form).
    MoveTo(usize),
}

/// Parse the CSI sequence starting at `i` (`s[i]` is ESC). Returns
/// the index just past the sequence and its kind; `None` while the
/// bytes present are a strict PREFIX of a legal sequence (a chunk
/// boundary split it). Anything outside the engine's grammar
/// panics — the model asserts the grammar, it never guesses.
fn csi_at(s: &[u8], i: usize) -> Option<(usize, Csi)> {
    match s.get(i + 1) {
        None => return None, // "ESC"
        Some(b'[') => {}
        other => panic!("only CSI sequences are emitted, got {other:?}"),
    }
    match s.get(i + 2) {
        None => return None, // "ESC ["
        Some(b'H') => return Some((i + 3, Csi::Home)),
        Some(b'J') => return Some((i + 3, Csi::EraseBelow)),
        Some(b'K') => return Some((i + 3, Csi::EraseEol)),
        Some(d) if d.is_ascii_digit() => {}
        other => panic!("unexpected CSI final byte {other:?}"),
    }
    // MoveTo: ESC [ {row} ; 1 H — rows are 1-based.
    let mut j = i + 2;
    while matches!(s.get(j), Some(d) if d.is_ascii_digit()) {
        j += 1;
    }
    match s.get(j) {
        None => return None,
        Some(b';') => {}
        other => panic!("MoveTo must carry ';1H', got {other:?}"),
    }
    match s.get(j + 1) {
        None => return None,
        Some(b'1') => {}
        other => panic!("MoveTo must carry ';1H', got {other:?}"),
    }
    match s.get(j + 2) {
        None => return None,
        Some(b'H') => {}
        other => panic!("MoveTo must carry ';1H', got {other:?}"),
    }
    let row = std::str::from_utf8(&s[i + 2..j])
        .expect("MoveTo row is ASCII digits")
        .parse()
        .expect("MoveTo row fits usize");
    Some((j + 3, Csi::MoveTo(row)))
}

impl MiniTerm {
    pub(super) fn new(height: usize) -> Self {
        MiniTerm {
            height,
            rows: vec![String::new(); height],
            cursor: 0,
            current: String::new(),
            pending: Vec::new(),
        }
    }

    /// Resize like a real terminal: shrink drops rows, grow reveals
    /// blank ones (the engine's own `painted` law repaints exactly
    /// the revealed rows).
    pub(super) fn resize(&mut self, height: usize) {
        self.height = height;
        self.rows.resize(height, String::new());
        self.cursor = self.cursor.min(height - 1);
        self.current.clear();
    }

    /// Apply one chunk of an emitted stream (the engine's whole
    /// grammar). Any split point is legal; see the module header.
    pub(super) fn apply(&mut self, chunk: &[u8]) {
        let mut stream = std::mem::take(&mut self.pending);
        stream.extend_from_slice(chunk);
        let mut i = 0;
        while i < stream.len() {
            if stream[i] == 0x1b {
                let Some((next, csi)) = csi_at(&stream, i) else {
                    self.pending = stream[i..].to_vec();
                    return;
                };
                match csi {
                    Csi::Home => {
                        self.cursor = 0;
                        self.current.clear();
                    }
                    Csi::EraseBelow => {
                        // Erase from the cursor row to the end of screen.
                        for row in self.rows.iter_mut().skip(self.cursor) {
                            row.clear();
                        }
                    }
                    Csi::EraseEol => {
                        // The row becomes the content written this pass
                        // (the engine writes whole rows at column 1, so
                        // this is the confirm).
                        self.rows[self.cursor] = std::mem::take(&mut self.current);
                    }
                    Csi::MoveTo(row) => {
                        self.cursor = row - 1;
                        self.current.clear();
                    }
                }
                i = next;
            } else if stream[i] == b'\n' {
                // A LF below the bottom row cannot happen (the tall
                // regime's no-trailing-LF law) — but a clamp would
                // MASK a regression, so the model asserts instead.
                assert!(
                    self.cursor + 1 < self.height,
                    "LF past the bottom row (tall-regime law violated)"
                );
                self.cursor += 1;
                self.current.clear();
                i += 1;
            } else {
                let start = i;
                while i < stream.len() && stream[i] != 0x1b && stream[i] != b'\n' {
                    i += 1;
                }
                let run = &stream[start..i];
                match std::str::from_utf8(run) {
                    Ok(text) => self.current.push_str(text),
                    // A multi-byte glyph the chunk boundary split (an
                    // incomplete tail at the very end of the chunk):
                    // the valid prefix lands, the tail waits in
                    // `pending` for the bytes that complete it.
                    Err(e) if e.error_len().is_none() && i == stream.len() => {
                        self.current
                            .push_str(std::str::from_utf8(&run[..e.valid_up_to()]).unwrap());
                        self.pending = run[e.valid_up_to()..].to_vec();
                        self.rows[self.cursor] = self.current.clone();
                        return;
                    }
                    Err(_) => panic!("content is valid UTF-8"),
                }
                // Content writes at column 1: replace the row.
                self.rows[self.cursor] = self.current.clone();
            }
        }
    }

    /// The audit invariant: rows 0..visible hold the frame, rows
    /// visible..height hold nothing (the normal regime's tail clear
    /// or the reset's erase-below guarantees the emptiness; the tall
    /// regime has no rows beyond the viewport).
    pub(super) fn assert_matches(&self, lines: &[String], height: usize) {
        let visible = lines.len().min(height);
        for (r, want) in lines.iter().take(visible).enumerate() {
            assert_eq!(
                self.rows[r],
                *want,
                "ghost cell: row {r} drifted from the frame (model height {}, \
                 frame rows {}, visible {visible})",
                self.height,
                lines.len()
            );
        }
        for (r, row) in self.rows[visible..self.height].iter().enumerate() {
            let r = visible + r;
            assert!(
                row.is_empty(),
                "ghost row {r}: stale content below the frame ({:?})",
                row
            );
        }
    }

    /// How many rows hold content — the raw measure the blink law
    /// below is stated on.
    pub(super) fn nonblank(&self) -> usize {
        self.rows.iter().filter(|row| !row.is_empty()).count()
    }

    /// The blink law's floor (night-cybermaster-2): the rows that
    /// hold content in BOTH stable screens — up before the frame and
    /// still up after it. A frame is free to blank a row (that is
    /// its own content: a row that goes quiet) or to fill one; what
    /// no read cut may do is show such a doubly-live row BLANK in
    /// between — that is an erase landing before its rewrite, the
    /// flash. Both screens must already share the current height.
    pub(super) fn jointly_nonblank(before: &MiniTerm, after: &MiniTerm) -> usize {
        debug_assert_eq!(before.rows.len(), after.rows.len(), "same height");
        before
            .rows
            .iter()
            .zip(&after.rows)
            .filter(|(b, a)| !b.is_empty() && !a.is_empty())
            .count()
    }
}

/// One churn frame: every row mutates by a seeded LCG step (rates,
/// labels, blank rows, identical-to-previous frames all occur).
pub(super) fn churn_frame(lcg: &mut u64, rows: usize, prev: &[String]) -> Vec<String> {
    let mut lines = Vec::with_capacity(rows);
    for r in 0..rows {
        *lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let step = (*lcg >> 33) % 10;
        if step == 0 && r < prev.len() {
            // Identical row: the idle fast path's food.
            lines.push(prev[r].clone());
        } else if step == 1 {
            lines.push(String::new());
        } else {
            let mut label = format!("row {r} ");
            let mut v = *lcg;
            for _ in 0..(3 + step as usize) {
                v = v.wrapping_mul(6364136223846793005).wrapping_add(1);
                let _ = write!(label, "{}", (b'a' + (v % 26) as u8) as char);
            }
            lines.push(label);
        }
    }
    lines
}

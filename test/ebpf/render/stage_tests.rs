// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The stage pins (night-engrave-monitor, the Band edition's width
//! law): the stage clamps at its width, the left air is the floor
//! half of the spare columns, the pad seats a line without touching
//! a narrow frame and without a heap event, the classic 80x24 frame
//! is byte-for-byte untouched, a wide frame centers the stage with
//! equal air at both rails, and the quality rung carries the deep
//! family's figures on the row (the deep line retiring above the
//! stage width). One file per contract, wired from render/stage.rs.

use super::*;
use crate::ebpf::connections::{ConnectionMap, Proto, SocketInfo, TcpDeepWindow};
use crate::ebpf::identity::{IdentityMap, ProcessIdentity};
use crate::ebpf::loader::{CgroupDelta, CounterSummary};
use crate::ebpf::render::eagle::render_eagle_eyes_at;
use crate::ebpf::render::{BaselineLane, FrameGeometry, ScrollState, SessionState};
use crate::output::display_width;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// The stage never exceeds its width and never shrinks a narrower
/// frame: the stage IS the frame below 100 columns.
#[test]
fn stage_width_clamps_at_the_stage() {
    assert_eq!(width(76), 76, "the classic content width rides as is");
    assert_eq!(width(100), STAGE_W);
    assert_eq!(
        width(196),
        STAGE_W,
        "a 200-column frame composes at the stage"
    );
}

/// The left air is the floor half of the spare columns (an odd
/// spare column lands on the right — the same rounding the centered
/// titles take); a frame at or below the stage has none.
#[test]
fn stage_air_is_the_floor_half() {
    assert_eq!(air(76), 0);
    assert_eq!(air(100), 0);
    assert_eq!(air(101), 0, "one spare column rides the right side");
    assert_eq!(air(102), 1);
    assert_eq!(air(196), 48, "200 columns: 48 left, 48 right");
}

/// The pad seats one line at the stage's left edge and leaves a
/// narrow frame's line untouched.
#[test]
fn pad_seats_a_line_without_touching_a_narrow_frame() {
    let mut narrow = String::from("row");
    pad(&mut narrow, 76);
    assert_eq!(narrow, "row");
    let mut wide = String::from("row");
    pad(&mut wide, 196);
    assert_eq!(wide, format!("{}row", " ".repeat(48)));
    let mut odd = String::from("row");
    pad(&mut odd, 101);
    assert_eq!(odd, "row", "the odd spare column is the right side's");
}

/// The pad obeys the frame's zero-heap law: on a line whose capacity
/// is warm, the stage's left air goes in without a heap event — the
/// insert is in place. (The line is the pin's own: the test binary's
/// shared pool may be full of other tests' short lines, and a line
/// the full pool refuses would make a pool-sourced pin count the
/// pool's state, not the pad's law.)
#[test]
fn pad_holds_the_zero_heap_law() {
    let mut line = String::with_capacity(1024);
    line.push('x');
    pad(&mut line, 196);
    pad(&mut line, 400);
    let before = super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed);
    for _ in 0..64 {
        line.clear();
        line.push('x');
        pad(&mut line, 196);
        pad(&mut line, 400);
        pad(&mut line, 76);
    }
    assert_eq!(
        super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed) - before,
        0,
        "the stage pad writes into the warm line only"
    );
    let _ = super::super::pooled_line();
}

/// The law holds on a REAL wide frame: composing the 200-column frame
/// round after round, recycling its lines the way the live loop does,
/// stops carving once the pool is warm — the stage's air costs no
/// heap event at any width.
#[test]
fn a_wide_frame_holds_the_zero_heap_law() {
    // The live loop's own shape: the fixtures, the session, the
    // scroll state, and the frame vector are built ONCE and reused
    // round over round (the bench pins' discipline — a fixture built
    // inside the counted round would count its own construction, not
    // the frame's composition), and the spent lines return to the
    // pool exactly as the live loop returns them.
    let summary = summary(7001, 1_400_000, 240_000);
    let identity = identity();
    let mut session = SessionState::new();
    let mut scroll = ScrollState::new();
    let mut lines = Vec::new();
    let mut round = || {
        render_eagle_eyes_at(
            &mut lines,
            &summary,
            &[],
            &identity,
            None,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &mut session,
            &BaselineLane::new(),
            Duration::from_secs(70),
            FrameGeometry {
                width: 200,
                height: 30,
            },
            &mut scroll,
        );
        super::super::recycle_frame_lines(&mut lines);
    };
    let mut settled = false;
    for _ in 0..64 {
        let before = super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed);
        round();
        settled = super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed) == before;
        if settled {
            break;
        }
    }
    assert!(
        settled,
        "the 200-column frame never stopped carving over 64 rounds"
    );
    let before = super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed);
    round();
    assert_eq!(
        super::super::alloc_lens::ALLOCS.load(Ordering::Relaxed) - before,
        0,
        "the stage-padded frame composes without a heap event"
    );
}

fn summary(cg: u32, dl: u64, ul: u64) -> CounterSummary {
    CounterSummary {
        total_packets: 1,
        total_bytes: ul,
        total_ingress_packets: 1,
        total_ingress_bytes: dl,
        cgroups: vec![CgroupDelta {
            cgroup_id: cg,
            packets: 1,
            bytes: ul,
            total_bytes: ul,
            ingress_packets: 1,
            ingress_bytes: dl,
            ingress_total_bytes: dl,
        }],
    }
}

fn identity() -> IdentityMap {
    let mut identity = IdentityMap::new();
    identity.insert(ProcessIdentity {
        cgroup_id: 7001,
        uid: 1000,
        comm: "curl".to_string(),
    });
    identity
}

/// A one-socket curl holder with a readable deep window (rtt 40.2ms
/// ± 14.6ms, 0 of 287 segments retransmitted).
fn seeded_conns() -> ConnectionMap {
    let mut conns = ConnectionMap::new();
    conns.install_deep_windows(HashMap::from([(
        100u64,
        TcpDeepWindow {
            rtt_us: 40_200,
            rttvar_us: 14_600,
            retrans_window: 3,
            segs_out_window: 287,
        },
    )]));
    conns.insert(
        7001,
        crate::ebpf::connections::CgroupConnections {
            total_procs: 1,
            socket_holders: vec![crate::ebpf::connections::ProcessDetail {
                pid: 4242,
                comm: "curl".to_string(),
                sockets: vec![SocketInfo {
                    inode: 42,
                    proto: Proto::Tcp,
                    remote: "149.50.211.154:4444".to_string(),
                    state: "ESTABLISHED",
                    queued: false,
                    cookie: Some(100),
                    deep: None,
                }],
            }],
        },
    );
    conns
}

fn strip(line: &str) -> String {
    let mut out = String::new();
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&n) = it.peek() {
                    it.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn render(width: usize, height: usize, conns: Option<&ConnectionMap>) -> Vec<String> {
    let mut lines = Vec::new();
    render_eagle_eyes_at(
        &mut lines,
        &summary(7001, 1_400_000, 240_000),
        &[],
        &identity(),
        conns,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(70),
        FrameGeometry { width, height },
        &mut ScrollState::new(),
    );
    lines.iter().map(|l| strip(l)).collect()
}

/// The classic 80x24 frame is untouched by the stage: the header
/// still starts at the canonical text column (no left air), and the
/// deep line still rides under the row.
#[test]
fn classic_frame_is_untouched_by_the_stage() {
    let lines = render(80, 24, Some(&seeded_conns()));
    let header = lines
        .iter()
        .find(|l| l.contains("top process"))
        .expect("header");
    assert!(
        header.starts_with(" │=> top process"),
        "no stage air below the stage width: {header}"
    );
    assert!(
        lines.iter().any(|l| l.contains("tcp eps")),
        "the deep line keeps its seat below the stage width"
    );
}

/// A 200-column frame centers the stage: every body row takes 48
/// columns of left air after the rail gutter, every row renders the
/// frame width exactly, and the figures close 48 columns of right
/// air short of the rail — two equal margins, no void inside a row.
#[test]
fn wide_frame_centers_the_stage_with_equal_air() {
    let lines = render(200, 30, None);
    let lead = format!(" │{}", " ".repeat(48));
    let header = lines
        .iter()
        .find(|l| l.contains("top process"))
        .expect("header");
    assert!(
        header.starts_with(&format!("{lead}=> top process")),
        "the stage's left air seats the header: {header:?}"
    );
    let rank1 = lines
        .iter()
        .find(|l| l.contains("cg:7001"))
        .expect("rank-1 row");
    assert!(
        rank1.starts_with(&lead),
        "the stage's left air seats the data rows: {rank1:?}"
    );
    // The figures end at the stage's right gutter: two columns of
    // gutter, then the 48 columns of right air, then the rail.
    assert!(
        rank1.ends_with(&format!("{}│", " ".repeat(50))),
        "the right air mirrors the left: {rank1:?}"
    );
    for (i, row) in lines.iter().enumerate() {
        let width = display_width(row);
        assert_eq!(width, 199, "row {i} renders the frame width: {row:?}");
    }
    // The title bar alone spans the frame: its text stays centered
    // on the FRAME, not the stage.
    assert!(lines[0].contains("zyntralium eagle-eyes"));
}

/// The quality rung (the stage's shape): the row carries the deep
/// family's figures — the retrans share `3/287` and the rtt pair
/// `40.2ms ±14.6ms` — under the centered `retrans` and `rtt` titles,
/// and the deep line is gone from the frame (one row per app).
#[test]
fn quality_rung_rides_the_row_and_retires_the_deep_line() {
    let lines = render(120, 30, Some(&seeded_conns()));
    let header = lines
        .iter()
        .find(|l| l.contains("top process"))
        .expect("header");
    assert!(
        header.contains("download") && header.contains("rtt"),
        "the quality rung titles the rtt column: {header}"
    );
    // The rtt title's cell closes at the stage's right gutter: the
    // cell's own trailing slack, the two-column gutter, then the
    // eight columns of right air a 120-column frame carries.
    let trailing = header.len() - header.trim_end_matches([' ', '│']).len() - 1;
    assert!(
        (15..=20).contains(&trailing),
        "the rtt title closes inside the stage's right air ({trailing} trailing columns): {header:?}"
    );
    let rank1 = lines
        .iter()
        .find(|l| l.contains("cg:7001"))
        .expect("rank-1 row");
    assert!(
        rank1.contains("3/287") && rank1.contains("40.2ms ±14.6ms") && rank1.contains("1.6 MB"),
        "rates, total, share, rtt — one row: {rank1}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("tcp eps")),
        "the deep line retires above the stage width"
    );
}

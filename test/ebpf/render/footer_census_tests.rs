// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Footer census pins (NIGHT-engrave-7) — the counter-explosion
//! ladder and the limit line's brand tier, split from footer_tests.rs
//! when the new pins pushed that file past the owner's LOC cap (one
//! file per contract, the footer tree's own split discipline).
//! Helpers are local: the classic 80x24 geometry the pinned frames
//! render at.

use crate::ebpf::identity::{IdentityMap, ProcessIdentity};
use crate::ebpf::loader::{CgroupDelta, CounterSummary};
use crate::ebpf::render::BaselineLane;
use crate::ebpf::render::ScrollState;
use crate::ebpf::render::eagle::render_eagle_eyes_at;
use crate::ebpf::render::{FrameGeometry, SessionState};
use std::time::Duration;

/// The 80x24 classic terminal (the piped-fallback probe).
fn classic() -> FrameGeometry {
    FrameGeometry {
        width: 80,
        height: 24,
    }
}

/// A one-cgroup traffic frame (the footer_tests shape, local copy —
/// the split keeps each pin file self-contained).
fn frame(cg: u32, dl: u64, ul: u64) -> CounterSummary {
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

/// NIGHT-engrave-7 (the counter-explosion hardening): the census
/// line's packet count rides the SI compact ladder. The owner's
/// report — "24 packets" at open, "2244843 packets" eight hours
/// later — ends here: the session accumulator still counts every
/// packet, the display reads what a human parses at a glance.
#[test]
fn footer_census_packets_ride_the_si_compact_ladder() {
    let mut lines = Vec::new();
    let summary = CounterSummary {
        total_packets: 2_244_843,
        total_bytes: 700_000,
        total_ingress_packets: 2_244_843,
        total_ingress_bytes: 900_000,
        cgroups: vec![CgroupDelta {
            cgroup_id: 7001,
            packets: 1_122_421,
            bytes: 700_000,
            total_bytes: 700_000,
            ingress_packets: 1_122_422,
            ingress_bytes: 900_000,
            ingress_total_bytes: 900_000,
        }],
    };
    render_eagle_eyes_at(
        &mut lines,
        &summary,
        &[],
        &IdentityMap::new(),
        None,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(3600),
        classic(),
        &mut ScrollState::new(),
    );
    let joined = lines.join("\n");
    assert!(
        joined.contains("2.2M packets + 1 cgroups"),
        "the eight-hour census reads the compact figure, got: {joined:?}"
    );
    // The fresh-start figure stays exact — the small-count contract.
    let mut fresh = Vec::new();
    render_eagle_eyes_at(
        &mut fresh,
        &frame(7001, 500, 500),
        &[],
        &IdentityMap::new(),
        None,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(2),
        classic(),
        &mut ScrollState::new(),
    );
    assert!(
        fresh.join("\n").contains("2 packets + 1 cgroups"),
        "small counts render verbatim, never 1.0K"
    );
}

#[test]
fn the_strip_name_rides_the_brand_tier() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ebpf/render/strip.rs");
    let src =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("strip.rs source readable: {e}"));
    assert!(
        src.contains("out.push_str(brand_open());"),
        "the consumer's name must render through the brand tier — the \
         theme-aware tier (the strip's one living accent since \
         night-engrave-monitor moved the actionable line to --depth)"
    );
    assert!(
        !src.contains("suggestion("),
        "suggestion white is the CLI error surface's own tier; the monitor's \
         strip follows the theme"
    );
}

#[test]
fn the_census_total_can_read_zettabytes() {
    let mut session = SessionState::new();
    // 55 x u64::MAX download legs: past 1 ZB (1e21) in the u128
    // accumulator — the kernel counters wrapped 54 times on the way
    // and the session kept counting every byte of it.
    for _ in 0..55 {
        session.absorb(&frame(7001, u64::MAX, 0));
        session.note_frame(
            &frame(7001, u64::MAX, 0),
            std::time::Duration::from_secs(1),
            None,
        );
    }
    // A live identity entry for the counted cgroup (NIGHT-hunt-Z1's
    // dead-transient filter: an unnamed, unmoving row leaves the
    // board, and this census is about a LIVE app's zettabytes).
    let mut identity = IdentityMap::new();
    identity.insert(ProcessIdentity {
        cgroup_id: 7001,
        uid: 1000,
        comm: "brave".to_string(),
    });
    let mut lines = Vec::new();
    render_eagle_eyes_at(
        &mut lines,
        &frame(7001, 0, 0),
        &[],
        &identity,
        None,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut session,
        &BaselineLane::new(),
        Duration::from_secs(20_113_100), // ~233 days: 1 ZB at 1 Tbps
        classic(),
        &mut ScrollState::new(),
    );
    let joined = lines.join("\n");
    assert!(
        joined.contains("232d:18h = 1.0 ZB"),
        "the uptime horizon and the grand ride the status strip, got: {joined:?}"
    );
    assert!(
        joined.contains("= 1.0 ZB"),
        "the session grand total crosses the zettabyte and says so, got: {joined:?}"
    );
}

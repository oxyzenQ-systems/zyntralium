// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Footer tier pins (NIGHT-engrave-4; re-cut by night-engrave-monitor
//! for the three bands): the compression ladder the short-terminal
//! degradation walks down, and the RENDERED frames at each tier —
//! which band rows survive where. Split from footer_tests.rs
//! when the engrave-4 rebuild pushed that file past the owner's LOC
//! cap (cosmostrix Pattern C: one file per contract, #[path]-wired
//! from src/ebpf/render/footer.rs exactly like the composition pins).

use super::{FooterTier, plan_footer_tier};
use crate::ebpf::identity::{IdentityMap, ProcessIdentity};
use crate::ebpf::loader::{CgroupDelta, CounterSummary};
use crate::ebpf::render::BaselineLane;
use crate::ebpf::render::ScrollState;
use crate::ebpf::render::eagle::render_eagle_eyes_at;
use crate::ebpf::render::{FrameGeometry, SessionState};
use std::time::Duration;

fn identity_with(comms: &[(&str, u32)]) -> IdentityMap {
    let mut identity = IdentityMap::new();
    for (comm, cg) in comms {
        identity.insert(ProcessIdentity {
            cgroup_id: *cg,
            uid: 1000,
            comm: (*comm).to_string(),
        });
    }
    identity
}

/// A one-cgroup traffic frame.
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

/// The band frame's compression ladder (NIGHT-boost-14;
/// night-engrave-monitor): the budget is the title bar, the tier's
/// top rows (the strip and, on the rich tiers, its grid), the
/// table's chrome (header plus grid), the tier's bottom band, and
/// one data row. The classic 80x24 carries Full; a 10-row window is
/// Full's floor, 9 drops to Compact (the air above the stamp goes),
/// 8..7 to Minimal (the stamp goes, the strip loses its grid), and
/// the survival floor holds from 6 down (the strip goes; the header,
/// the rows, and the key hints are the whole frame). The rare
/// identities-unresolved note costs one line and moves every
/// boundary up one.
#[test]
fn footer_tier_ladder() {
    assert_eq!(plan_footer_tier(24, 0), FooterTier::Full);
    assert_eq!(
        plan_footer_tier(9, 0),
        FooterTier::Full,
        "9 = 1 title + 2 strip and grid + 2 table chrome + 3 band + 1 row"
    );
    assert_eq!(plan_footer_tier(8, 0), FooterTier::Compact);
    assert_eq!(plan_footer_tier(7, 0), FooterTier::Minimal);
    assert_eq!(plan_footer_tier(6, 0), FooterTier::Minimal);
    assert_eq!(plan_footer_tier(5, 0), FooterTier::Tiny);
    assert_eq!(plan_footer_tier(1, 0), FooterTier::Tiny, "survival floor");
    // The rare identities-unresolved note rides under the strip and
    // is accounted: it costs one line, so every boundary moves up one.
    assert_eq!(plan_footer_tier(10, 1), FooterTier::Full);
    assert_eq!(plan_footer_tier(9, 1), FooterTier::Compact);
    assert_eq!(plan_footer_tier(7, 1), FooterTier::Minimal);
    assert_eq!(plan_footer_tier(6, 1), FooterTier::Tiny);
}

fn render(height: usize) -> Vec<String> {
    let identity = identity_with(&[("alacritty", 7001)]);
    let mut lines = Vec::new();
    render_eagle_eyes_at(
        &mut lines,
        &frame(7001, 500_000, 5_000),
        &[],
        &identity,
        None,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(70),
        FrameGeometry { width: 80, height },
        &mut ScrollState::new(),
    );
    lines
}

const HINTS: &str = "1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section";

/// The tier degradation on rendered frames (night-engrave-monitor):
/// Compact drops the air above the stamp, Minimal drops the stamp
/// and the strip's grid, Tiny drops the strip — the key hints and
/// one table row survive every height. Rendered heights carry the
/// closing border row, so the ladder sees height-1.
#[test]
fn footer_tiers_degrade_in_the_band_order() {
    // Full (rendered 10, the ladder's floor): the strip, its grid,
    // one table row, and the whole bottom band — hints, air, stamp.
    let full = render(10);
    assert_eq!(full.len(), 10, "pinned to the terminal height");
    assert!(
        full[1].contains("alacritty · 2 packets + 1 cgroups"),
        "the strip opens the frame: {}",
        full[1]
    );
    assert!(full[2].starts_with(" │─"), "the grid roofs the table");
    assert!(full[3].contains("top process"), "the header under the grid");
    assert!(full[4].starts_with(" │─"), "the header's grid: {}", full[4]);
    assert!(
        full[5].starts_with(" │    1  "),
        "one data row survives: {}",
        full[5]
    );
    assert!(full[6].contains(HINTS), "the key hints: {}", full[6]);
    assert!(
        full[7].chars().all(|c| c == ' ' || c == '│'),
        "the owner's gap above the stamp (one blank row): {:?}",
        full[7]
    );
    assert!(
        full[8].starts_with(" │  v"),
        "the stamp is the last content row: {}",
        full[8]
    );
    assert!(full[9].starts_with(" ╰"), "the closing border: {}", full[9]);

    // Compact (rendered 9): the air goes; the hints and the stamp
    // close the frame; the strip and its grid stay.
    let compact = render(9);
    assert_eq!(compact.len(), 9);
    assert!(
        compact[1].contains("alacritty · 2 packets + 1 cgroups"),
        "the strip rides Compact: {}",
        compact[1]
    );
    assert!(compact[2].starts_with(" │─"), "the grid rides Compact");
    assert!(compact[6].contains(HINTS), "the key hints: {}", compact[6]);
    assert!(
        compact[7].starts_with(" │  v"),
        "the stamp directly under the hints — no air: {}",
        compact[7]
    );

    // Minimal (rendered 7): the stamp goes and the strip loses its
    // grid — the strip sits directly above the column header; the
    // hints are the frame's last content row.
    let minimal = render(7);
    assert_eq!(minimal.len(), 7);
    assert!(
        minimal[1].contains("alacritty · 2 packets + 1 cgroups"),
        "the strip rides Minimal: {}",
        minimal[1]
    );
    assert!(
        minimal[2].contains("top process"),
        "no grid under the strip at Minimal — the header follows: {}",
        minimal[2]
    );
    assert!(
        minimal[3].starts_with(" │─"),
        "the header's own grid stays: {}",
        minimal[3]
    );
    assert!(
        !minimal
            .iter()
            .any(|l| l.contains(") by rezky_nightky (oxyzenQ)")),
        "the stamp dropped at Minimal"
    );
    assert!(minimal[5].contains(HINTS), "the key hints: {}", minimal[5]);

    // Tiny (rendered 6): the strip goes too; the column header, one
    // row, and the key hints are the whole frame.
    let tiny = render(6);
    assert_eq!(tiny.len(), 6);
    assert!(
        tiny[1].contains("top process"),
        "no strip at survival height — the header follows the title: {}",
        tiny[1]
    );
    assert!(
        !tiny.iter().any(|l| l.contains("packets +")),
        "the census left the frame at Tiny"
    );
    assert!(tiny[4].contains(HINTS), "the key hints: {}", tiny[4]);
}

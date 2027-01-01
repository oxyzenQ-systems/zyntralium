// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Pinned footer composition pins (NIGHT-boost-14; re-cut by
//! NIGHT-engrave-3, REBUILT by NIGHT-engrave-4): the owner's
//! engraved layout (the consumer headline, the session census, the
//! `= grand` total row, the limit suggestion, the status line, the
//! gap above the copyright), the pin itself (frame spanning the
//! terminal height with the footer near the bottom, never following
//! the table), and the saturated-session render. The tier ladder
//! and the rendered tier degradation live in footer_tier_tests.rs
//! (split when the engrave-4 rebuild pushed this file past the
//! owner's LOC cap), and the adaptive subprocess-detail pins live
//! with the detail tree's own pins. One file per contract, the same
//! #[path] discipline as the diff engine's pins. `super::` reaches
//! the footer module; the eagle renderer core is imported across
//! the render tree (it is `pub(super)` there).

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

/// The 80x24 classic terminal (the piped-fallback probe).
fn classic() -> FrameGeometry {
    FrameGeometry {
        width: 80,
        height: 24,
    }
}

/// One flanked row (mono, as tests run piped): inset column + rail +
/// content padded to the 76-column inset + rail — the exact wrap
/// contract for footer text rows (NIGHT-boost-20; NIGHT-engrave-8
/// added the leading inset and the one-column-shorter frame).
fn flanked(content: &str) -> String {
    let pad = " ".repeat(76 - content.chars().count());
    format!(" │{content}{pad}│")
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

/// NIGHT-improve-2 line-building pin (NIGHT-boost-14 composition;
/// re-cut by night-engrave-monitor for the three bands): the
/// renderer fills the caller's vector — the title bar first, the
/// status strip under it (the census family in one line: an idle
/// board speaks honest zeroes), the grid roofing the table, the
/// rare identities note, the waiting note when idle, blank padding
/// in the middle, and the bottom band last (the key hints, the
/// owner's gap above the stamp, the build stamp as the frame's last
/// content row), the whole frame spanning exactly the terminal height.
#[test]
fn eagle_frame_builds_lines() {
    let mut lines = Vec::new();
    render_eagle_eyes_at(
        &mut lines,
        &CounterSummary::default(),
        &[],
        &IdentityMap::new(),
        None,
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(70),
        classic(),
        &mut ScrollState::new(),
    );
    assert_eq!(lines.len(), 24, "the frame is pinned to the height");
    // NIGHT-engrave-12: the title rides the bar's middle — the
    // frame composes at 78 cols, the 21-col rebrand-era core
    // carrying 26 dashes left, 27 right (floor left, remainder
    // right; night-masterclass-rebrand-1: the 18-col zelynic-era
    // core carried 28 a side), inset column first.
    assert!(
        lines[0].starts_with(&format!(" ╭{} zyntralium eagle-eyes ", "─".repeat(26))),
        "the centered title: {}",
        lines[0]
    );
    // The top band (night-engrave-monitor): the strip under the
    // title — honest zeroes on an idle board, the peak pair dropped
    // whole at the classic width (the piecewise law) — then the
    // grid, then the rare note (an empty identity map).
    assert_eq!(
        lines[1],
        flanked("  0 packets + 0 cgroups · 1m:10s = 0 B"),
        "the status strip under the title, flanked by the rails"
    );
    assert_eq!(
        lines[2],
        format!(" │{}│", "─".repeat(76)),
        "the grid roofs the table under the strip"
    );
    assert_eq!(
        lines[3],
        flanked("  (identities unresolved — labels show raw cgroup IDs)"),
        "the rare note rides under the strip, where it explains the labels: {}",
        lines[3]
    );
    assert!(lines.contains(&flanked("   waiting for traffic…").to_string()));
    // The bottom band: the key hints, the owner's gap above the
    // stamp, the build stamp as the frame's LAST content row — the
    // closing border row (NIGHT-boost-20) after it.
    assert_eq!(
        lines[20],
        flanked("  1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section"),
        "the key hints open the bottom band: {}",
        lines[20]
    );
    assert_eq!(
        lines[21],
        flanked(""),
        "the owner's gap above the stamp (one blank, only that one)"
    );
    assert!(
        lines[22].starts_with(" │  v") && lines[22].contains(") by rezky_nightky (oxyzenQ)"),
        "the build stamp is the frame's last content row: {}",
        lines[22]
    );
    assert!(
        lines[23].starts_with(" ╰"),
        "the closing border row: {}",
        lines[23]
    );
}

/// The band frame pins to the bottom (NIGHT-boost-14's law;
/// night-engrave-monitor's shape): the strip carries the champion's
/// name — the raw label when the identity is unresolved, the
/// identity-honest name, so the strip never goes dark over an
/// identity miss — with the session census and the usage story; the
/// table renders whatever height remains; the bottom band (the key
/// hints, the owner's gap, the build stamp) sits at the bottom of
/// the terminal whatever the table does.
#[test]
fn band_frame_pins_to_the_bottom() {
    let mut lines = Vec::new();
    let summary = CounterSummary {
        total_packets: 478,
        total_bytes: 240_000,
        total_ingress_packets: 421,
        total_ingress_bytes: 1_400_000,
        cgroups: vec![CgroupDelta {
            cgroup_id: 7001,
            packets: 57,
            bytes: 240_000,
            total_bytes: 240_000,
            ingress_packets: 421,
            ingress_bytes: 1_400_000,
            ingress_total_bytes: 1_400_000,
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
        Duration::from_secs(70),
        classic(),
        &mut ScrollState::new(),
    );
    let joined = lines.join("\n");
    assert_eq!(lines.len(), 24, "pinned to the terminal height");
    // The strip: SESSION packets (57 ul + 421 dl) + the board count,
    // one horizon, the usage story — the raw label as the name.
    assert_eq!(
        lines[1],
        flanked("  cg:7001 · 478 packets + 1 cgroups · 1m:10s = 1.6 MB"),
        "the strip names the champion and carries the census: {}",
        lines[1]
    );
    assert_eq!(
        lines[3],
        flanked("  (identities unresolved — labels show raw cgroup IDs)"),
        "the rare note rides under the strip: {}",
        lines[3]
    );
    // The table: the rank-1 row carries the session total.
    let rank1 = lines
        .iter()
        .position(|l| l.starts_with(" │    1  "))
        .unwrap_or_else(|| panic!("no rank-1 row in: {joined}"));
    assert_eq!(
        rank1, 6,
        "strip, grid, note, header, grid, then the first row: {joined}"
    );
    assert!(
        lines[rank1].contains("cg:7001") && lines[rank1].contains("1.6 MB"),
        "the row carries the label and the session total: {}",
        lines[rank1]
    );
    // The bottom band sits at the bottom whatever the table did.
    assert_eq!(
        lines[20],
        flanked("  1s realtime - theme oQs - q quit - t theme - ↑↓ scroll - ←→ section"),
        "the key hints: {}",
        lines[20]
    );
    assert_eq!(lines[21], flanked(""), "the owner's gap above the stamp");
    assert!(
        lines[22].starts_with(" │  v"),
        "the build stamp is the frame's last content row: {}",
        lines[22]
    );
}

/// The strip names the AUTODETECT consumer (NIGHT-hunt-8 lineage,
/// re-cut by night-engrave-monitor): the rank-1 cgroup's busiest
/// PROCESS (curl, the socket holder) rides the strip — not the
/// cgroup's first-resolved comm (alacritty) — in the brand tier, the
/// strip's one living accent; the census rides beside it.
#[test]
fn the_strip_names_the_autodetect_consumer() {
    use crate::ebpf::connections::{
        CgroupConnections, ConnectionMap, ProcessDetail, Proto, SocketInfo,
    };

    let identity = identity_with(&[("alacritty", 7001)]);
    let mut conns = ConnectionMap::new();
    conns.insert(
        7001,
        CgroupConnections {
            total_procs: 2,
            socket_holders: vec![ProcessDetail {
                pid: 4242,
                comm: "curl".to_string(),
                sockets: vec![SocketInfo {
                    inode: 42,
                    proto: Proto::Tcp,
                    remote: "10.90.170.143:443".to_string(),
                    state: "ESTABLISHED",
                    queued: false,
                    cookie: None,
                    deep: None,
                }],
            }],
        },
    );
    let mut lines = Vec::new();
    render_eagle_eyes_at(
        &mut lines,
        &frame(7001, 500_000, 5_000),
        &[],
        &identity,
        Some(&conns),
        Duration::from_secs(1),
        Duration::from_secs(1),
        &mut SessionState::new(),
        &BaselineLane::new(),
        Duration::from_secs(70),
        classic(),
        &mut ScrollState::new(),
    );
    let strip = &lines[1];
    assert!(
        strip.contains("curl · 2 packets + 1 cgroups · 1m:10s = 505.0 KB"),
        "the busiest process headlines the strip with the census and the story: {strip}"
    );
    assert!(
        strip.contains(crate::output::brand_open())
            || crate::output::capability() == crate::output::ColorCapability::Mono,
        "the name rides the brand tier (or the host is mono, where every paint is empty): {strip}"
    );
    assert!(
        !strip.contains("alacritty"),
        "the cgroup's first-resolved comm is NOT the strip's name: {strip}"
    );
    assert_eq!(lines.len(), 24, "the pin is unchanged by the rebuild");
}

/// night-cybermaster-2: the signature stamp's PAINT follows the
/// active theme. The once-materialized colored string froze the
/// default's purple into every theme the monitor cycled to (the
/// owner's footer find); the text stays process-constant
/// (night-frontier-Z13's law) and the paint is composed per call
/// from the theme's own brand escape. The pin keeps its teeth at an
/// EXPLICIT depth (night-cybermaster-2's re-verification): the
/// ambient probe on a CI host is Mono, where every theme paints an
/// empty string, so a pin written against the probe alone passed a
/// deliberately frozen paint. The explicit depths below cannot.
#[test]
fn signature_stamp_paint_follows_the_active_theme() {
    use crate::output::ColorCapability;
    use crate::output::theme::{Slot, Theme, escape_for};
    use crate::output::{reset, signature_footer_into, signature_footer_into_at};

    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::output::theme::set(Theme::Oqs);
        }
    }
    let _guard = Restore;

    let stamp_at = |theme: Theme, cap: ColorCapability| {
        crate::output::theme::set(theme);
        let mut out = String::new();
        signature_footer_into_at(&mut out, cap);
        out
    };
    let brand_open =
        |theme: Theme, cap: ColorCapability| escape_for(theme, Slot::Brand, false, cap);

    for cap in [
        ColorCapability::TrueColor,
        ColorCapability::Color256,
        ColorCapability::Color16,
        ColorCapability::Mono,
    ] {
        let oqs = stamp_at(Theme::Oqs, cap);
        let laser = stamp_at(Theme::Laser, cap);
        let (oqs_open, laser_open) = (brand_open(Theme::Oqs, cap), brand_open(Theme::Laser, cap));

        // The paint is the active theme's brand escape at THIS depth,
        // closed by the reset.
        assert!(
            oqs.starts_with(oqs_open),
            "{cap:?}: the default's stamp leads with the default's brand open: {oqs:?}"
        );
        assert!(
            laser.starts_with(laser_open),
            "{cap:?}: the cycled stamp leads with the cycled theme's brand open: {laser:?}"
        );
        assert!(oqs.ends_with(reset()) && laser.ends_with(reset()));

        // The texts are the same process-constant engraving — only the
        // paint moved.
        let oqs_text = &oqs[oqs_open.len()..oqs.len() - reset().len()];
        let laser_text = &laser[laser_open.len()..laser.len() - reset().len()];
        assert_eq!(
            oqs_text, laser_text,
            "the engraving's text is theme-independent"
        );
        if !matches!(cap, ColorCapability::Mono) {
            // The teeth: under every color-capable depth the two
            // themes' stamps differ — a frozen paint fails here.
            assert_ne!(
                oqs, laser,
                "{cap:?}: the estate purple and the laser rose are different paints"
            );
        }
    }

    // The stamp reads v<version> (<commit>) by <identity>.
    let bare = stamp_at(Theme::Oqs, ColorCapability::Mono);
    assert!(bare.starts_with('v'), "the stamp's text: {bare:?}");

    // The ambient wrapper composes exactly what the explicit seam
    // does at the probed depth.
    let probed = stamp_at(Theme::Laser, crate::output::capability());
    let mut ambient = String::new();
    signature_footer_into(&mut ambient);
    assert_eq!(ambient, probed, "the wrapper rides the probed depth");
}

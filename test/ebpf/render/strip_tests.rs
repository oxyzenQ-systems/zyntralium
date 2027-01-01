// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The status strip's pins (night-engrave-monitor, the Band
//! edition's top band): the census family in one line under the
//! consumer's name, honest zeroes on an idle board, the piecewise
//! law (a segment that cannot fit WHOLE is dropped, never cut), and
//! the one living accent (the name in the brand color, shortened
//! with the ellipsis when the frame cannot hold it).

use super::*;
use crate::ebpf::render::footer::FooterTier;
use crate::output::{brand_open, grey_open, reset};
use std::time::Duration;

fn census(packets: u64, cgroups: usize, uptime: Duration, grand: u128) -> FooterCensus {
    FooterCensus {
        tier: FooterTier::Full,
        grand,
        peak_dl: 2_200_000,
        peak_ul: 1_200_000,
        packets,
        cgroups,
        identities_unresolved: false,
        uptime,
    }
}

fn strip(width: usize, name: Option<&str>, c: &FooterCensus) -> String {
    let mut out = String::new();
    status_strip_into(&mut out, c, width, name);
    out.replace(grey_open(), "")
        .replace(brand_open(), "")
        .replace(reset(), "")
}

/// The whole family on one line at the stage width: the consumer,
/// the packets and cgroups, the usage horizon and the grand total,
/// the peak pair.
#[test]
fn strip_carries_the_census_family_in_one_line() {
    let c = census(8, 4, Duration::from_secs(3720), 3_500_000);
    assert_eq!(
        strip(100, Some("chrome"), &c),
        "  chrome · 8 packets + 4 cgroups · 1h:2m = 3.5 MB · peak arrival dl | ul = 2.2 MB/s | 1.2 MB/s"
    );
}

/// An idle board speaks honest zeroes — never a blank strip, never
/// a fabricated figure.
#[test]
fn idle_strip_speaks_honest_zeroes() {
    let mut c = census(0, 0, Duration::ZERO, 0);
    c.peak_dl = 0;
    c.peak_ul = 0;
    assert_eq!(
        strip(100, None, &c),
        "  0 packets + 0 cgroups · 0s = 0 B · peak arrival dl | ul = 0 B/s | 0 B/s"
    );
}

/// The piecewise law: a segment that cannot fit whole inside the
/// width (the two-column right gutter respected) is dropped — a
/// figure is never cut. Narrower frames drop the peak pair first,
/// then the usage story; the census stays as long as it fits.
#[test]
fn strip_drops_a_segment_it_cannot_hold_whole() {
    let c = census(8, 4, Duration::from_secs(3720), 3_500_000);
    // 76 (the classic content width): the peak pair goes, the
    // census and the story stay.
    let s = strip(76, Some("chrome"), &c);
    assert_eq!(s, "  chrome · 8 packets + 4 cgroups · 1h:2m = 3.5 MB");
    assert!(!s.contains("peak"), "the peak pair is the first to go: {s}");
    // 40: the story goes too; the census stays whole.
    let s = strip(40, Some("chrome"), &c);
    assert_eq!(s, "  chrome · 8 packets + 4 cgroups");
    // 20: only the name and a whole census figure fit or nothing.
    let s = strip(20, Some("chrome"), &c);
    assert_eq!(s, "  chrome");
}

/// The name is the strip's one living accent — the brand color —
/// and a name the frame cannot hold shortens with the ellipsis at
/// the display boundary, never by a cut glyph.
#[test]
fn the_name_is_the_brand_accent_and_shortens_honestly() {
    let c = census(8, 4, Duration::from_secs(3720), 3_500_000);
    let mut raw = String::new();
    status_strip_into(&mut raw, &c, 100, Some("chrome"));
    let open = brand_open();
    assert!(
        raw.contains(&format!("{open}chrome{}", reset())),
        "the name rides the brand color: {raw:?}"
    );
    let long = "a-very-long-consumer-name-indeed";
    let s = strip(30, Some(long), &c);
    assert!(
        s.starts_with("  a-very-long-consumer…") || s.contains('…'),
        "an over-wide name shortens with the ellipsis: {s}"
    );
    assert!(
        s.chars().count() <= 28,
        "the shortened name stays inside the width: {s}"
    );
}

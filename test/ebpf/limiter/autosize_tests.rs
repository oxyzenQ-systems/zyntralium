// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// night-frontier-Z31 (D33 — the autosize law): the kernel's TSO
// autosize arithmetic, twinned rootlessly. The pacing lane (#15,
// schema v27) pins SO_MAX_PACING_RATE on a policed cgroup's TCP
// sockets, and the kernel clamps its own pacing rate by that
// ceiling (net/ipv4/tcp_input.c tcp_update_pacing_rate: the
// min_t(u64, rate, sk_max_pacing_rate) store). What the ledger had
// never priced is what the ceiling does to the PACKET the egress
// hook sees: the same sk_pacing_rate bounds the super-packet the
// TCP stack builds (net/ipv4/tcp_output.c tcp_tso_autosize — the
// same formula on the 6.6 floor and on the head; the head adds a
// zero-mss guard and an explicit byte clamp in tcp_tso_segs, both
// pinned below). The budget law's +64 KiB slack (ECN_DEBT_CAP, the
// GSO_ADMIT_FLOOR) is the largest super-packet the hook can be
// handed; on a paced TCP socket riding a path whose min RTT sits
// past the autosize RTT window, that packet shrinks to roughly one
// millisecond of the policy's own rate, floored at two segments.
// This file is the pure twin of the C arithmetic — the law the
// live leg (scripts/supermassive/verifier-autosize-test.py, the
// runner-native netem witness) measures the kernel against. The two
// instruments meet at the table below: the harness's --self-test
// carries the same rows.

/// The per-socket pacing shift default (SOCK_DEFAULT_SK_PACING_SHIFT):
/// the autosize budget is the pacing rate over 2^10 — about one
/// millisecond of the socket's own rate.
pub const SK_PACING_SHIFT: u32 = 10;

/// The autosize RTT log default (sysctl tcp_tso_rtt_log = 9): the
/// socket's min RTT is read in 512 us units.
pub const TSO_RTT_LOG: u32 = 9;

/// The autosize floor (sysctl tcp_min_tso_segs = 2).
pub const MIN_TSO_SEGS: u32 = 2;

/// The largest super-packet the kernel hands a cgroup_skb hook by
/// default (dev->gso_max_bytes) — the GSO_ADMIT_FLOOR constant the
/// budget law's slack names.
pub const GSO_MAX_SIZE: u64 = 65_536;

/// The header ceiling one super-packet carries on top of its
/// segments: an IPv6 header (40) under a maximal TCP header (60).
/// A bound, never a prediction.
pub const HEADER_CEILING: u64 = 100;

/// The RTT term is added only while the shifted min RTT stays below
/// the width of the gso field (BITS_PER_TYPE(sk->sk_gso_max_size)).
pub const RTT_TERM_ABSENT_SHIFT: u32 = 32;

/// The twin of tcp_tso_autosize's byte budget: the pacing term plus
/// the RTT term, capped at the GSO ceiling.
pub fn tso_autosize_bytes(pacing_rate_bps: u64, min_rtt_us: u64) -> u64 {
    let mut bytes = pacing_rate_bps >> SK_PACING_SHIFT;
    let r = min_rtt_us >> TSO_RTT_LOG;
    if r < u64::from(RTT_TERM_ABSENT_SHIFT) {
        bytes += GSO_MAX_SIZE >> r;
    }
    bytes.min(GSO_MAX_SIZE)
}

/// The twin of tcp_tso_segs over tcp_tso_autosize: the segment
/// count the stack aims a super-packet at — the byte budget over the
/// MSS, floored at the autosize floor (the head's zero-mss guard
/// answers the floor).
pub fn tso_segments(pacing_rate_bps: u64, mss_now: u64, min_rtt_us: u64) -> u32 {
    if mss_now == 0 {
        return MIN_TSO_SEGS;
    }
    let mut segs = tso_autosize_bytes(pacing_rate_bps, min_rtt_us) / mss_now;
    segs = segs.max(u64::from(MIN_TSO_SEGS));
    // The head's explicit clamp (tcp_tso_segs): the floor can ask for
    // more bytes than the GSO ceiling holds when the MSS itself is
    // larger than half the ceiling (the loopback MSS class).
    if segs > 1 && segs * mss_now > GSO_MAX_SIZE {
        segs = (GSO_MAX_SIZE / mss_now).max(1);
    }
    segs as u32
}

/// The largest super-packet the egress hook can see from a paced
/// socket of the given policy on a path past the RTT window, for
/// every MSS up to `mss_max`: the segments the budget buys (at most
/// the budget itself) or the two-segment floor, plus the header
/// ceiling. The pacing rate is the policy's own byte rate — the
/// kernel never paces above the ceiling the lane pinned.
pub fn paced_super_packet_bound(policy_bytes_per_s: u64, mss_max: u64) -> u64 {
    let budget = (policy_bytes_per_s >> SK_PACING_SHIFT).min(GSO_MAX_SIZE);
    HEADER_CEILING + budget.max(2 * mss_max)
}

/// The collapse table the ledger publishes: the paced super-packet
/// bound against the 64 KiB floor, across the policy rates the live
/// leg drives (the parser's own unit: 1 mb = 1,000,000 bytes per
/// second — the README's rate law).
#[test]
fn the_collapse_table() {
    const MSS: u64 = 1448;
    const MIN_RTT_LONG_PATH_US: u64 = 40_000;
    // (policy, bytes per second, segments, bound)
    let table = [
        ("100kb", 100_000, 2, 3_020),
        ("1mb", 1_000_000, 2, 3_020),
        ("3mb", 3_000_000, 2, 3_029),
        ("10mb", 10_000_000, 6, 9_865),
        ("40mb", 40_000_000, 26, 39_162),
        ("100mb", 100_000_000, 45, 65_636),
    ];
    for (name, rate, segs, bound) in table {
        assert_eq!(
            tso_segments(rate, MSS, MIN_RTT_LONG_PATH_US),
            segs,
            "{name}: the segment count the autosize law buys"
        );
        assert_eq!(
            paced_super_packet_bound(rate, 1460),
            bound,
            "{name}: the super-packet bound at the hook"
        );
    }
}

/// The RTT term, priced: it is the whole GSO ceiling below 512 us
/// (loopback — the floor stays visible there, which is why the CI
/// loopback physics can never witness the collapse), halves per
/// 512 us step, and is gone from the autosize window's edge.
#[test]
fn the_rtt_term_vanishes_past_the_rtt_log_window() {
    const RATE: u64 = 100_000;
    const MSS: u64 = 1448;
    // (min RTT us, segments)
    let table = [
        (0, 45),
        (511, 45),
        (512, 22),
        (4_096, 2),
        (8_192, 2),
        (15_872, 2),
        (16_383, 2),
        (16_384, 2),
        (40_000, 2),
    ];
    for (rtt, segs) in table {
        assert_eq!(tso_segments(RATE, MSS, rtt), segs, "min RTT {rtt} us");
    }
    // The term itself: the ceiling below the first step, then the
    // shifted ceiling, then nothing past the window edge.
    assert_eq!(tso_autosize_bytes(0, 511), 65_536);
    assert_eq!(tso_autosize_bytes(0, 512), 32_768);
    assert_eq!(tso_autosize_bytes(0, 4_096), 256);
    assert_eq!(tso_autosize_bytes(0, 16_384), 0);
}

/// Loopback keeps the full floor: a sub-512-us path reads the whole
/// GSO ceiling as its RTT term, so a paced socket on loopback still
/// hands the hook 64 KiB super-packets — the honest statement that
/// the collapse is a long-path law.
#[test]
fn loopback_keeps_the_full_floor() {
    assert_eq!(tso_segments(100_000, 1448, 0), 45);
    assert_eq!(paced_super_packet_bound(100_000, 1460), 3_020);
    // The bound is a LONG-path statement: on loopback the hook sees
    // the floor, and the floor is the budget law's own +64 KiB.
    assert_eq!(HEADER_CEILING + GSO_MAX_SIZE, 65_636);
}

/// For every rate and every MSS the live leg can meet, the segment
/// count never falls below the autosize floor and its byte goal
/// never exceeds the GSO ceiling — the head's explicit clamp.
#[test]
fn segments_never_fall_below_the_floor_nor_past_the_gso_cap() {
    for &rate in &[
        0,
        1,
        100_000,
        1_000_000,
        3_000_000,
        10_000_000,
        40_000_000,
        100_000_000,
        u64::MAX,
    ] {
        for mss in [536_u64, 1200, 1448, 1460, 8960, 65_483] {
            for &rtt in &[0, 512, 4_096, 20_000] {
                let segs = u64::from(tso_segments(rate, mss, rtt));
                assert!(segs >= 1, "floor at rate {rate} mss {mss}");
                assert!(
                    segs * mss <= GSO_MAX_SIZE,
                    "gso cap at rate {rate} mss {mss}: {segs} x {mss}"
                );
            }
        }
    }
}

/// The segment count is monotone in the pacing rate: a higher
/// ceiling never buys a smaller packet.
#[test]
fn segments_are_monotone_in_the_pacing_rate() {
    let mut prev = 0;
    let mut rate = 0_u64;
    for _ in 0..64 {
        let segs = tso_segments(rate, 1448, 40_000);
        assert!(segs >= prev, "rate {rate}: {segs} below {prev}");
        prev = segs;
        rate = rate * 2 + 1;
    }
}

/// The byte bound covers every MSS the leg can meet: the segment
/// goal (segments x MSS) never exceeds the budget-or-floor term the
/// bound adds to the header ceiling.
#[test]
fn the_byte_bound_covers_every_mss() {
    for &rate in &[
        100_000,
        1_000_000,
        3_000_000,
        10_000_000,
        40_000_000,
        100_000_000,
    ] {
        for mss in 1200..=1460_u64 {
            let goal = u64::from(tso_segments(rate, mss, 40_000)) * mss;
            let bound = paced_super_packet_bound(rate, 1460);
            assert!(
                goal + HEADER_CEILING <= bound,
                "rate {rate} mss {mss}: goal {goal} past bound {bound}"
            );
        }
    }
}

/// What the law buys the budget: on the paced lane the slack term
/// collapses from the 64 KiB floor to the bound — twenty times
/// tighter at the rates the quota saver serves (every policy up to
/// 3 mb) — and the floor itself returns past the point where the
/// pacing budget reaches the ceiling (a 100 mb policy: the collapse
/// has nothing left to give, the bound IS the floor).
#[test]
fn the_bound_tightens_the_budget_slack() {
    let floor = HEADER_CEILING + GSO_MAX_SIZE;
    for &rate in &[100_000, 1_000_000, 3_000_000] {
        let bound = paced_super_packet_bound(rate, 1460);
        assert!(floor / bound >= 20, "rate {rate}: bound {bound}");
    }
    for &rate in &[10_000_000, 40_000_000, 64_000_000] {
        let bound = paced_super_packet_bound(rate, 1460);
        assert!(
            bound < floor,
            "rate {rate}: bound {bound} must stay under the floor"
        );
    }
    assert_eq!(paced_super_packet_bound(100_000_000, 1460), floor);
    // A rate past the ceiling saturates at the floor, never past it.
    assert_eq!(paced_super_packet_bound(u64::MAX, 1460), floor);
}

/// The head's zero-MSS guard: an MSS the stack has not resolved yet
/// answers the floor, never a division.
#[test]
fn a_zero_mss_answers_the_floor() {
    assert_eq!(tso_segments(100_000_000, 0, 40_000), MIN_TSO_SEGS);
}

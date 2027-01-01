// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// night-frontier-Z31 (D34 — the boot-clock span, schema v38): the
// rootless pins of the clock-domain law. Before v38 the object read
// the monotonic clock (CLOCK_MONOTONIC / bpf_ktime_get_ns), which
// does not count suspend, so a --during span on a host that slept
// outlived its wall promise by exactly the slept time — the residue
// the v23 ledger stated. The object now reads the boot clock
// (CLOCK_BOOTTIME / bpf_ktime_get_boot_ns): monotonic time PLUS the
// suspend total. The pins model the two clocks the way the kernel
// defines them — for every instant, boot = mono + the sleep total
// so far — and hold the kernel core (ebpf/src/during.rs, the one
// inclusion during_tests.rs owns) and the userspace twin to the
// same verdict across a sleep. The live leg
// (scripts/supermassive/verifier-bootclock-test.py) drives the real
// object through a real suspend wherever the host offers one.

use super::during_tests::ebpf_during::{
    PolicyWindow as KernelWindow, WINDOW_KIND_DAILY, WINDOW_KIND_SPAN,
    window_active as kernel_active,
};
use crate::ebpf::limiter::during::{during_to_window, wall_minus_boot, window_state};
use crate::ebpf::limiter::during_parse::parse_during;
use crate::ebpf::limiter::types::PolicyWindowRaw;

const NS_PER_SEC: u64 = 1_000_000_000;
const HOUR: u64 = 3600 * NS_PER_SEC;

/// The kernel's own definition of the two clocks, as a test model:
/// the boot clock is the monotonic clock plus everything the host
/// slept through before the instant.
fn boot_of(mono_ns: u64, slept_ns: u64) -> u64 {
    mono_ns + slept_ns
}

fn kernel_row(user: &PolicyWindowRaw) -> KernelWindow {
    KernelWindow {
        kind: user.kind,
        reserved: user.reserved,
        start_boot_ns: user.start_boot_ns,
        end_boot_ns: user.end_boot_ns,
        start_s: user.start_s,
        end_s: user.end_s,
    }
}

/// The law itself: an eight-hour span applied at T, on a host that
/// sleeps seven of those hours, ends at T + 8 h of WALL time — the
/// kernel core says so on the boot clock while the monotonic clock
/// is still one hour awake into the span (the v23 verdict, shown
/// beside the v38 one so the pin names what moved).
#[test]
fn a_span_keeps_its_wall_promise_across_a_sleep() {
    let apply_boot = 1_000 * NS_PER_SEC;
    let spec = parse_during("8h").expect("the grammar parses 8h");
    let user = during_to_window(&spec, apply_boot);
    assert_eq!(user.kind, WINDOW_KIND_SPAN);
    assert_eq!(user.end_boot_ns, apply_boot + 8 * HOUR);
    let kernel = kernel_row(&user);

    // Seven hours of the span were slept through: at the span's end
    // the host has been awake for one hour of it.
    let slept = 7 * HOUR;
    let end_boot = user.end_boot_ns;
    let end_mono = end_boot - slept;
    assert_eq!(boot_of(end_mono, slept), end_boot);

    // The kernel core on the boot clock (the clock the object reads):
    // the last nanosecond inside is active, the end is not.
    assert!(kernel_active(&kernel, end_boot - 1, 0));
    assert!(!kernel_active(&kernel, end_boot, 0));
    // The userspace classifier agrees: the span has expired.
    let wall_now = end_boot + 1_700_000_000_000_000_000;
    assert_eq!(window_state(&user, wall_now, end_boot), "expired");
    assert_eq!(window_state(&user, wall_now, end_boot - 1), "active");
    // The monotonic clock at the same instant is still inside the
    // span — the verdict the v23 object would have given, the slept
    // time the span used to outlive its promise by.
    assert!(kernel_active(&kernel, end_mono, 0));
}

/// The span edge is exact to the nanosecond in the boot domain:
/// inclusive start, exclusive end, no margin — the drift-free
/// translation carried over from the monotonic domain whole.
#[test]
fn the_span_edge_is_exact_to_the_nanosecond() {
    let start = 5_000_000_000;
    let kernel = KernelWindow {
        kind: WINDOW_KIND_SPAN,
        reserved: 0,
        start_boot_ns: start,
        end_boot_ns: start + 60 * NS_PER_SEC,
        start_s: 0,
        end_s: 0,
    };
    assert!(!kernel_active(&kernel, start - 1, 0));
    assert!(kernel_active(&kernel, start, 0));
    assert!(kernel_active(&kernel, start + 60 * NS_PER_SEC - 1, 0));
    assert!(!kernel_active(&kernel, start + 60 * NS_PER_SEC, 0));
}

/// The wall bridge round-trips in the boot domain: boot plus
/// (wall minus boot) IS the wall for every instant a real host can
/// reach, and a wall behind the boot clock saturates to the
/// under-enforcement zero.
#[test]
fn the_wall_bridge_round_trips_in_the_boot_domain() {
    for boot in [
        0_u64,
        1,
        1_000_000,
        1_700_000_000 * NS_PER_SEC,
        u64::MAX / 4,
    ] {
        for delta in [0_u64, 1, 1_000_000, 1_700_000_000_000_000_000] {
            let wall = boot + delta;
            assert_eq!(boot.saturating_add(wall_minus_boot(wall, boot)), wall);
        }
        assert_eq!(wall_minus_boot(boot.saturating_sub(1), boot), 0);
    }
}

/// The bridge survives a sleep: the wall and the boot clock both
/// advance by the slept time, so an offset stamped before a sleep is
/// still exact after it — the DAILY wall read (the legacy kind the
/// verdict still honors) stays on the wall across the sleep, where a
/// monotonic-domain bridge would have read the wall early by the
/// slept time.
#[test]
fn the_wall_bridge_survives_a_sleep() {
    let wall_0 = 1_760_000_000 * NS_PER_SEC;
    let boot_0 = 100_000 * NS_PER_SEC;
    let offset_before = wall_minus_boot(wall_0, boot_0);
    let awake = 3 * NS_PER_SEC;
    let slept = 9 * HOUR;
    let wall_1 = wall_0 + awake + slept;
    let boot_1 = boot_0 + awake + slept;
    assert_eq!(wall_minus_boot(wall_1, boot_1), offset_before);
    // The bridge read at the later instant reconstructs the later
    // wall exactly, sleep included.
    assert_eq!(boot_1.saturating_add(offset_before), wall_1);
    // A monotonic-domain bridge (boot without the sleep) would read
    // the wall early by exactly the slept time.
    let mono_1 = boot_1 - slept;
    assert_eq!(mono_1.saturating_add(offset_before), wall_1 - slept);
    // The kernel core's DAILY read rides the boot-domain bridge: the
    // effective wall is the true wall, so the daily verdict at the
    // later instant is the one the true wall gives.
    let daily = KernelWindow {
        kind: WINDOW_KIND_DAILY,
        reserved: 0,
        start_boot_ns: 0,
        end_boot_ns: 0,
        start_s: 9 * 3600,
        end_s: 17 * 3600,
    };
    let wall_secs = (wall_1 / NS_PER_SEC) % 86_400;
    let in_hours = (9 * 3600..17 * 3600).contains(&wall_secs);
    assert_eq!(kernel_active(&daily, boot_1, offset_before), in_hours);
}

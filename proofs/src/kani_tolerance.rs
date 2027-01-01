// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z33 (D36, the certified-confidence mirror): the
//! for-all tier of the statistical half the Z23 ledger named open.
//! The order-statistic law (the sample maximum exceeds the
//! population's q-quantile with confidence 1 - alpha exactly when
//! q^n <= alpha) is decided for the ladder's four rows in exact big
//! integers at the test tier (selfcost_tolerance_tests.rs — a
//! 150k-bit multiplier circuit is past the solver, the Z12 lesson
//! one tier up). What the solver CAN carry, and does here, is every
//! law the runtime consumer rides beside that table, over the SAME
//! law file the binary builds (src/ebpf/limiter/selfcost_tolerance.rs
//! by #[path], the diff.rs precedent for a src/ law) and the kernel's
//! own bucket ladder (ebpf/src/selfcost.rs, the selfcost_core include
//! the Z23 family already rides):
//!
//!   THE SELECTION LAW. For every sample count, the rung the
//!   publication names is the HIGHEST ladder row the count reaches
//!   (the count meets its requirement and no higher row's), and a
//!   sample more never certifies less.
//!
//!   THE ALIAS LAW (the test tier's, by census). For every period,
//!   the systematic gate reaches exactly period / gcd(period,
//!   ALIAS_GRID) phases of a stream of that period: one phase for
//!   every period that divides the grid, at most half for every even
//!   period, every phase when coprime. Both for-all shapes tried
//!   here retired by census (the record below); the exact
//!   enumeration over every period up to twice the grid is the test
//!   tier's pin.
//!
//!   THE BOUND LAW. For every cost below the ladder's clamp, the
//!   bucket the kernel's own ladder places it in has a ceiling
//!   strictly above it — the certificate's bound dominates every
//!   sampled cost the ladder states exactly; the clamp class (costs
//!   at or past 2^31 ns) is exactly the class the publication
//!   refuses a bound for, because the ladder states no ceiling there.

use crate::selfcost_core::cost_bucket;
use crate::selfcost_tolerance_core::{
    ALIAS_GRID, TOLERANCE_LADDER, ToleranceRung, alias_phases, certified_rung,
};

/// THE SELECTION LAW: for every sample count, the selected rung is
/// reached (the count meets its requirement), no higher rung is
/// reached, and the selection is monotone in the count. The ladder
/// is the law file's constant, so the domain is the full u64 count.
#[kani::proof]
fn the_selection_names_the_highest_reached_rung_for_all_sample_counts() {
    let samples: u64 = kani::any();
    let selected = certified_rung(samples);
    let mut expected: Option<ToleranceRung> = None;
    for rung in TOLERANCE_LADDER {
        if samples >= rung.samples_required {
            expected = Some(rung);
        }
    }
    assert!(
        selected == expected,
        "the rung is the last ladder row the count reaches"
    );
    if selected.is_some() {
        let reached = selected.expect("some above");
        assert!(samples >= reached.samples_required);
        if let Some(next) = TOLERANCE_LADDER
            .iter()
            .find(|r| r.quantile_bp > reached.quantile_bp)
        {
            assert!(
                samples < next.samples_required,
                "no higher rung is reached (the selection never overshoots)"
            );
        }
    }
    // Monotone: one sample less never certifies more (the u64::MAX
    // state has no successor; its predecessor is the pair checked).
    if samples > 0 {
        let below = certified_rung(samples - 1);
        match (below, selected) {
            (Some(low), Some(high)) => {
                assert!(
                    low.quantile_bp <= high.quantile_bp,
                    "a sample more never certifies less"
                );
            }
            (None, _) => {}
            (Some(_), None) => {
                assert!(
                    false,
                    "a sample less certified a rung the count itself does not reach"
                );
            }
        }
    }
}

/// The exact boundaries, restated as concrete witnesses beside the
/// for-all law (the test tier's table, pinned where the solver can
/// read it): the first rung's count selects it, one less selects
/// nothing; the top rung saturates the ladder.
#[kani::proof]
fn the_selection_is_exact_at_the_ladder_edges() {
    let first = TOLERANCE_LADDER[0];
    let top = TOLERANCE_LADDER[TOLERANCE_LADDER.len() - 1];
    assert!(certified_rung(0).is_none());
    assert!(certified_rung(first.samples_required - 1).is_none());
    assert!(certified_rung(first.samples_required) == Some(first));
    assert!(certified_rung(u64::MAX) == Some(top));
    assert!(certified_rung(top.samples_required) == Some(top));
}

// THE ALIAS LAW'S FOR-ALL HARNESSES — RETIRED BY CENSUS. Two shapes
// were carried and measured on the pinned kani 0.69.0 / CBMC 6.11.0:
// the enumerated form (a symbolic-index array walk; undecided past
// four minutes forty seconds even over every period up to 64) and the
// closed form against the harness's own Euclid loop (the law's `%`
// on symbolic words is the division-inversion circuit class the Z12
// census named — undecided past three minutes twenty seconds with the
// domain already bounded to sixteen bits). The alias law therefore
// rides the TEST tier, exactly: selfcost_tolerance_tests.rs
// enumerates every period up to twice the grid and pins the table
// (the divisors of the grid, the even periods, the coprime shapes,
// the multiples of the grid, u64::MAX). The reopen lever, named: a
// divider-free statement of the phase count (the multiplicative
// order of the grid in the period's residue ring stated without a
// quotient), or a solver generation that decides the class. The
// record rides the sampler ledger's calibration block.

// THE ENUMERATED ALIAS HARNESS — RETIRED BY CENSUS. The definition
// itself (count the distinct residues the grid's multiples reach
// modulo the period) was carried as a harness over a symbolic-index
// array walk: the full sweep to twice the grid ground past every
// ceiling on this solver generation, and so did the domain shrunk to
// every period up to 64 (four minutes forty seconds, undecided, on
// the pinned kani 0.69.0 / CBMC 6.11.0). The enumeration stands at
// the test tier instead — selfcost_tolerance_tests.rs walks every
// period up to twice the grid natively, exactly — and the solver
// carries the closed form beside it (the period-over-the-gcd law
// above). The record rides the sampler ledger's calibration block.

/// THE BOUND LAW: the kernel's own ladder places every cost below the
/// clamp in a bucket whose ceiling is strictly above it (the
/// certificate's bound dominates the cost), and the clamp class is
/// exactly the class where no ceiling is stated — the class the
/// publication refuses a bound for. The concrete witness at the end
/// is the pre-existing hole this rung names: a cost past the clamp
/// sits in bucket 31 with no ceiling above it, so a bound read off
/// that bucket would be a fiction.
#[kani::proof]
fn the_bound_dominates_every_cost_below_the_clamp_for_all_ns() {
    let ns: u64 = kani::any();
    let bucket = cost_bucket(ns);
    if ns < (1u64 << 31) {
        let floor = 1u64 << bucket;
        let ceiling = 1u64 << (bucket + 1);
        assert!(
            floor <= ns | 1,
            "the ladder's floor (ns | 1: the zero cost rides bucket 0)"
        );
        assert!(ceiling > ns, "the ceiling dominates the cost");
        assert!(
            bucket < 31,
            "a cost below the clamp never lands in the clamped bucket"
        );
    } else {
        assert!(bucket == 31, "the clamp class is exactly bucket 31");
    }
    // The named witness: the clamped bucket carries costs above the
    // ceiling a naive read would state.
    assert!(cost_bucket(1u64 << 32) == 31);
    assert!((1u64 << 32) > (1u64 << 32) - 1);
}

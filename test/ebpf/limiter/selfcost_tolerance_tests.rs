// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z33 (D36, the certified-confidence mirror): the
//! rootless pins for the statistical tier of the sampler theorem.
//! The runtime consumer reads a table (the ladder); the table's own
//! truth is decided HERE, in exact big integers — the solver tier
//! cannot carry a 150k-bit multiplier circuit (the Z12 lesson one
//! tier up), so the for-all tier proves the selection and the alias
//! law (proofs/src/kani_tolerance.rs, over this same law file by
//! #[path]) and this tier decides the powers once, exactly:
//!
//! - every rung is SUFFICIENT (level^n <= 1/20 at its n) and MINIMAL
//!   (level^(n-1) > 1/20) — the least n, never a rounded one;
//! - the same rows agree with the float estimate (the second,
//!   independent route: ceil(ln(alpha) / ln(level)));
//! - the selection is exact at every rung boundary and monotone
//!   across a full sweep of the ladder's domain;
//! - the certificate's bound is the last nonempty bucket's ceiling
//!   and nothing else;
//! - the alias law counts the phases a periodic stream can reach,
//!   cross-checked by brute force over the residues themselves;
//! - the text surface states the figure with its premise, and stays
//!   silent below the first rung.

use crate::ebpf::limiter::selfcost::{
    SELF_COST_SAMPLE_SHIFT, SelfCostRowRaw, certified_bound, format_level_bp,
};
use crate::ebpf::limiter::selfcost_tolerance::{
    ALIAS_GRID, TOLERANCE_CONFIDENCE_BP, TOLERANCE_LADDER, TOLERANCE_UNIT, ToleranceRung,
    alias_phases, certified_rung, confidence_denominator,
};

// ── the exact integer tier ──────────────────────────────────────────
// A minimal big unsigned integer, base 2^32, test-tree only: the
// production consumer never needs a power (it reads the ladder), so
// the arithmetic that decides the ladder lives beside its pins.

/// A little-endian limb vector; no leading-zero normalization is
/// needed for the multiply-and-compare discipline below.
#[derive(Clone, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_u64(v: u64) -> Self {
        let mut limbs = vec![v as u32];
        let high = (v >> 32) as u32;
        if high != 0 {
            limbs.push(high);
        }
        Self(limbs)
    }

    /// In-place multiply by a small factor (< 2^16), carrying across
    /// the limbs; the product of a 32-bit limb and a 16-bit factor
    /// fits a u64 with room for the carry.
    fn mul_small(&mut self, factor: u64) {
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let product = u64::from(*limb) * factor + carry;
            *limb = product as u32;
            carry = product >> 32;
        }
        while carry != 0 {
            self.0.push(carry as u32);
            carry >>= 32;
        }
    }

    /// Compare after stripping leading zero limbs.
    fn cmp_normalized(&self, other: &Self) -> core::cmp::Ordering {
        let a = self.0.iter().rev().skip_while(|&&l| l == 0).count();
        let b = other.0.iter().rev().skip_while(|&&l| l == 0).count();
        if a != b {
            return a.cmp(&b);
        }
        for (x, y) in self.0.iter().rev().zip(other.0.iter().rev()) {
            if x != y {
                return x.cmp(y);
            }
        }
        core::cmp::Ordering::Equal
    }
}

/// level^n against the confidence complement as exact integers:
/// `(level / unit)^n <= alpha` with `alpha = 1 / denominator` reads
/// `level^n * denominator <= unit^n` — the left and right sides
/// returned so the caller can compare the n and the n - 1 states
/// from one pass.
fn power_sides(level: u64, n: u64, denominator: u64) -> (Big, Big) {
    let mut level_pow = Big::from_u64(1);
    for _ in 0..n {
        level_pow.mul_small(level);
    }
    let mut left = level_pow;
    left.mul_small(denominator);
    let mut unit_pow = Big::from_u64(1);
    for _ in 0..n {
        unit_pow.mul_small(TOLERANCE_UNIT);
    }
    (left, unit_pow)
}

/// The confidence complement is exactly 1/20 (9500 bp of 10000) —
/// the alpha every exact comparison below rides.
#[test]
fn confidence_denominator_is_twenty() {
    assert_eq!(TOLERANCE_CONFIDENCE_BP, 9500);
    assert_eq!(confidence_denominator(), 20);
}

/// The ladder's truth, decided once in exact integers: each rung's
/// count is the LEAST n with level^n * 20 <= unit^n — sufficient at
/// n, insufficient at n - 1. A rung whose count drifted by one
/// fails here first (the sensitivity census's seeded fault for this
/// law rides this pin).
#[test]
#[cfg_attr(
    miri,
    ignore = "the exact big-integer ladder pins ride the native tier: hundreds of millions of limb steps are past the interpreter's budget"
)]
fn every_rung_is_the_exact_minimal_sample_count() {
    let denominator = confidence_denominator();
    for rung in &TOLERANCE_LADDER {
        let level = u64::from(rung.quantile_bp);
        let (left_at_n, right_at_n) = power_sides(level, rung.samples_required, denominator);
        assert!(
            left_at_n.cmp_normalized(&right_at_n) != core::cmp::Ordering::Greater,
            "level {level} bp: {} samples do NOT certify (level^n * {denominator} > unit^n)",
            rung.samples_required
        );
        let (left_below, right_below) = power_sides(level, rung.samples_required - 1, denominator);
        assert!(
            left_below.cmp_normalized(&right_below) == core::cmp::Ordering::Greater,
            "level {level} bp: {} samples already certify — the pinned count is not minimal",
            rung.samples_required - 1
        );
    }
}

/// The second, independent route: the float estimate of the least n
/// (ceil(ln(alpha) / ln(level))) agrees with every exact row — two
/// derivations meeting at a number, neither able to drift while the
/// other holds.
#[test]
fn every_rung_agrees_with_the_float_estimate() {
    let alpha = 1.0 / confidence_denominator() as f64;
    for rung in &TOLERANCE_LADDER {
        let level = f64::from(u32::from(rung.quantile_bp)) / TOLERANCE_UNIT as f64;
        let estimate = (alpha.ln() / level.ln()).ceil();
        assert_eq!(
            estimate as u64, rung.samples_required,
            "level {} bp",
            rung.quantile_bp
        );
    }
}

/// The ladder climbs: levels ascending, counts ascending, every
/// level inside the unit, the confidence below the unit.
#[test]
fn the_ladder_is_strictly_ascending() {
    assert_eq!(TOLERANCE_LADDER.len(), 4);
    for pair in TOLERANCE_LADDER.windows(2) {
        assert!(pair[0].quantile_bp < pair[1].quantile_bp);
        assert!(pair[0].samples_required < pair[1].samples_required);
    }
    for rung in &TOLERANCE_LADDER {
        assert!(u64::from(rung.quantile_bp) < TOLERANCE_UNIT);
        assert!(rung.samples_required > 1);
    }
    assert!(u64::from(TOLERANCE_CONFIDENCE_BP) < TOLERANCE_UNIT);
}

/// The selection is exact at every rung boundary: the rung's own
/// count selects it, one sample less selects the rung below (None
/// below the first — the honest absence).
#[test]
fn the_selection_is_exact_at_every_rung_boundary() {
    assert_eq!(certified_rung(0), None);
    for (index, rung) in TOLERANCE_LADDER.iter().enumerate() {
        assert_eq!(certified_rung(rung.samples_required), Some(*rung));
        let below = rung.samples_required - 1;
        let expected = if index == 0 {
            None
        } else {
            Some(TOLERANCE_LADDER[index - 1])
        };
        assert_eq!(
            certified_rung(below),
            expected,
            "rung {} bp",
            rung.quantile_bp
        );
    }
}

/// The selection is monotone across the ladder's whole domain and
/// saturates at the top rung: a sample more never certifies less.
#[test]
fn the_selection_is_monotone_and_saturates() {
    let top = TOLERANCE_LADDER[TOLERANCE_LADDER.len() - 1];
    let mut previous: Option<ToleranceRung> = None;
    for samples in 0..=(top.samples_required + 16) {
        let current = certified_rung(samples);
        if let (Some(prev), Some(cur)) = (previous, current) {
            assert!(cur.quantile_bp >= prev.quantile_bp, "samples {samples}");
        }
        previous = current;
    }
    assert_eq!(certified_rung(top.samples_required + 1), Some(top));
    assert_eq!(certified_rung(u64::MAX), Some(top));
}

/// The certificate's bound is the last nonempty bucket's ceiling —
/// a power of two one above the bucket-bounded maximum — for every
/// bucket the ladder states a ceiling for; the CLAMPED bucket (31)
/// refuses a bound (the ladder states no ceiling there), and an
/// empty fold answers None.
#[test]
fn the_bound_is_the_last_nonempty_bucket_ceiling() {
    let empty = SelfCostRowRaw::default();
    assert_eq!(certified_bound(&empty), None);
    for bucket in 0..31u32 {
        let mut row = SelfCostRowRaw::default();
        row.buckets[bucket as usize] = 7;
        assert_eq!(
            certified_bound(&row),
            Some(1u64 << (bucket + 1)),
            "bucket {bucket}"
        );
        let (_, max_ns) = crate::ebpf::limiter::selfcost::bucket_bounded_bounds(&row)
            .expect("a nonempty row has bounds");
        assert_eq!(certified_bound(&row), Some(max_ns + 1));
        // A lower bucket never moves the bound: the ceiling rides the
        // LAST nonempty bucket alone.
        row.buckets[0] = 3;
        assert_eq!(
            certified_bound(&row),
            Some(1u64 << (bucket + 1)),
            "bucket {bucket} with a lower one"
        );
    }
    // The clamp class: bucket 31 carries costs the ladder places at
    // or past 2^31 ns with no ceiling above them — no bound.
    let mut clamped = SelfCostRowRaw::default();
    clamped.buckets[31] = 2;
    assert_eq!(certified_bound(&clamped), None);
    clamped.buckets[10] = 5;
    assert_eq!(
        certified_bound(&clamped),
        None,
        "the last nonempty bucket decides"
    );
}

/// The alias grid IS the samplers' grid (the one-cadence family law
/// restated for the alias law's consumer).
#[test]
fn the_alias_grid_is_the_samplers_grid() {
    assert_eq!(ALIAS_GRID, 1u64 << SELF_COST_SAMPLE_SHIFT);
    assert_eq!(ALIAS_GRID, 1024);
}

/// The alias law, by table: a period dividing the grid is fully
/// aliased (one phase of many), every even period loses at least
/// half its phases, a period coprime with the grid keeps them all.
#[test]
fn the_alias_law_counts_the_phases_by_table() {
    assert_eq!(alias_phases(0), 0);
    for period in [2u64, 4, 8, 16, 32, 64, 128, 256, 512, 1024] {
        assert_eq!(alias_phases(period), 1, "period {period} divides the grid");
    }
    // A multiple of the grid keeps one phase per grid: two of 2048.
    assert_eq!(alias_phases(2048), 2);
    assert_eq!(alias_phases(4096), 4);
    // A one-phase stream is not aliased: its one phase is sampled.
    assert_eq!(alias_phases(1), 1);
    assert_eq!(alias_phases(1023), 1023);
    assert_eq!(alias_phases(3), 3);
    assert_eq!(alias_phases(1000), 125);
    assert_eq!(alias_phases(1536), 3);
    assert_eq!(alias_phases(768), 3);
    assert_eq!(alias_phases(6), 3);
    assert_eq!(alias_phases(u64::MAX), u64::MAX);
}

/// The alias law, by brute force: the count of phases equals the
/// number of distinct residues the GRID's multiples reach modulo the
/// period — the definition itself, enumerated (the phases the gate's
/// admitted positions can land on).
#[test]
fn the_alias_law_agrees_with_the_enumerated_phases() {
    let grid = ALIAS_GRID;
    for period in 1..=(2 * grid) {
        let mut seen = vec![false; period as usize];
        for k in 0..period {
            seen[((k * grid) % period) as usize] = true;
        }
        let enumerated = seen.iter().filter(|&&s| s).count() as u64;
        assert_eq!(alias_phases(period), enumerated, "period {period}");
    }
}

/// The level text: basis points rendered as a percent figure with
/// no trailing zero beyond the unit's own resolution.
#[test]
fn the_level_text_has_no_spurious_precision() {
    assert_eq!(format_level_bp(TOLERANCE_CONFIDENCE_BP), "95%");
    assert_eq!(format_level_bp(9900), "99%");
    assert_eq!(format_level_bp(9950), "99.5%");
    assert_eq!(format_level_bp(9990), "99.9%");
    assert_eq!(format_level_bp(9999), "99.99%");
    assert_eq!(format_level_bp(1), "0.01%");
}

/// The text surface states the figure WITH its premise once the
/// ladder is reached, and stays silent below the first rung (no
/// confidence clause without a certificate).
#[test]
fn the_text_states_the_premise_beside_the_figure() {
    use crate::ebpf::render::{SelfCostSection, self_cost_section_lines};
    let row_with = |samples: u64| {
        let mut row = SelfCostRowRaw::default();
        row.buckets[10] = samples;
        row.sum_ns = samples * 1500;
        row
    };
    let reached = SelfCostSection::from_rows(Some(row_with(733)), None, None, None)
        .expect("a sampled download half");
    let line = &self_cost_section_lines(&reached)[0];
    assert!(
        line.contains(" · 95% confidence: ≥99.5% of verdicts < 2.0us (random-sample premise)"),
        "the certificate clause with its premise: {line}"
    );
    let short = SelfCostSection::from_rows(Some(row_with(298)), None, None, None)
        .expect("a sampled download half");
    let line = &self_cost_section_lines(&short)[0];
    assert!(!line.contains("confidence"), "below the first rung: {line}");
}

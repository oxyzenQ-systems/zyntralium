// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The certified-confidence mirror (night-frontier-Z33, D36) — the
//! statistical tier of the sampler soundness theorem (Z23), the
//! owner's named deeper half ("the lower-bound-on-samples-at-
//! confidence half"). Z23 proved the sampled set a published row
//! folds IS the set the gate sampled; nothing said what N samples
//! prove about the verdicts the gate never saw. This file carries
//! that law, and it is DISTRIBUTION-FREE on purpose: a concentration
//! bound on the mean (Chernoff, sub-Gaussian tails) needs a
//! distribution assumption the tree refuses to assume without field
//! evidence — the Z23 ledger's named verdict — but the ORDER-
//! STATISTIC route needs none. For a random sample of n verdict
//! costs and the population's q-quantile, the probability that the
//! sample maximum falls below it is exactly q^n (every sample must
//! land below it, independently). So the sample maximum exceeds the
//! q-quantile with confidence at least 1 - alpha exactly when
//!
//! ```text
//! q^n <= alpha          (q and alpha rationals: the exact form)
//! ```
//!
//! and the whole certificate is an integer power comparison — no
//! logarithm, no float, no model of the cost distribution. The
//! arithmetic is decided once, offline, in exact big integers (the
//! test tier's pins, selfcost_tolerance_tests.rs — the solver tier
//! cannot carry a 150k-bit multiplier circuit, the Z12 lesson one
//! tier up), and the runtime consumer reads the table this file
//! pins: the rung a sample count certifies. The law is core-only and
//! dependency-free so the proofs crate includes the same bytes the
//! binary builds (the #[path] include law).
//!
//! THE PREMISE, stated where the number is born: the bound holds
//! when the sampled set is a random sample of the verdict
//! population — the admission point must not depend on the verdict's
//! cost. The gate Z23 pinned is SYSTEMATIC (one admission every
//! 2^SHIFT ticks per CPU, a fixed position in every block), so a
//! stream whose per-CPU period divides the grid lands every sample
//! on the same phase of itself — the alias the [`alias_phases`] law
//! counts. The publication carries the premise beside the figure;
//! the field log (docs/FIELD_EVIDENCE.md) watches it; the
//! de-alias-by-construction lever (a uniformly placed admission per
//! block — one map-memory load on the unsampled arm, a schema bump)
//! is the lane the ledger names for the day the premise must hold by
//! construction rather than by measurement.

/// The confidence every rung of the ladder certifies at, in basis
/// points of the unit (9500 = 95 percent — the alpha the exact
/// power comparison carries is 1/20). One unit for both figures of
/// the certificate (the quantile level rides the same unit), so a
/// script never mixes permilles and percent.
pub const TOLERANCE_CONFIDENCE_BP: u16 = 9500;

/// The basis-point unit the certificate's two levels ride (100 bp
/// = 1 percent).
pub const TOLERANCE_UNIT: u64 = 10_000;

/// The grid the systematic gate lays over each CPU's tick stream:
/// one admission per `ALIAS_GRID` ticks. Equal to the samplers'
/// `1 << SELF_COST_SAMPLE_SHIFT` (the pins hold the two constants
/// equal — the Z23 one-cadence family law, restated for the alias
/// law's own consumer).
#[allow(dead_code)] // the pins' law: the alias family's consumer is the test tier
pub const ALIAS_GRID: u64 = 1 << 10;

/// One rung of the certified-quantile ladder: a population quantile
/// level (basis points of [`TOLERANCE_UNIT`]) and the EXACT minimal
/// sample count that certifies it at [`TOLERANCE_CONFIDENCE_BP`] —
/// the least n with `(level / unit)^n <= 1/20`, decided in exact
/// integers by the test tier (sufficiency at n, failure at n - 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToleranceRung {
    pub quantile_bp: u16,
    pub samples_required: u64,
}

/// The ladder, ascending. A publication names the HIGHEST rung its
/// sample count reaches — the exact certified level for an arbitrary
/// n sits between two rungs, so the rung errs LOW on the level it
/// claims, never high (the tool does not flatter itself).
pub const TOLERANCE_LADDER: [ToleranceRung; 4] = [
    ToleranceRung {
        quantile_bp: 9_900,
        samples_required: 299,
    },
    ToleranceRung {
        quantile_bp: 9_950,
        samples_required: 598,
    },
    ToleranceRung {
        quantile_bp: 9_990,
        samples_required: 2_995,
    },
    ToleranceRung {
        quantile_bp: 9_999,
        samples_required: 29_956,
    },
];

/// The highest rung a sample count certifies: the last ladder row
/// whose `samples_required` the count reaches. None below the first
/// rung — the honest absence, never a zero dressed as a confidence.
#[must_use]
pub fn certified_rung(samples: u64) -> Option<ToleranceRung> {
    TOLERANCE_LADDER
        .iter()
        .rev()
        .find(|rung| samples >= rung.samples_required)
        .copied()
}

/// The alpha the ladder certifies at, as the exact fraction
/// `1 / denominator` ([`TOLERANCE_CONFIDENCE_BP`] in basis points of
/// [`TOLERANCE_UNIT`] leaves the complement — 500 bp = 1/20).
#[allow(dead_code)] // the pins' law: the exact tier's alpha, beside the ladder it decides
#[must_use]
pub const fn confidence_denominator() -> u64 {
    TOLERANCE_UNIT / (TOLERANCE_UNIT - TOLERANCE_CONFIDENCE_BP as u64)
}

/// The alias law: how many of a stream's own phases the systematic
/// gate can ever sample. A stream whose per-CPU period is `period`
/// ticks has `period` phases; the gate admits tick positions that
/// are multiples of [`ALIAS_GRID`], so the phases it reaches are the
/// residues of those multiples modulo the period — exactly
/// `period / gcd(period, ALIAS_GRID)` of them. One when the period
/// divides the grid (every sample the same phase of the stream:
/// fully aliased); HALF the phases for every even period (the
/// alternating cheap/expensive stream is the shape to keep in mind —
/// every sample lands on the same parity); every phase when the
/// period is coprime with the grid. The fraction of the stream the
/// samples can stand for is `1 / gcd(period, ALIAS_GRID)`. A period
/// of zero is no stream — the answer is zero, the honest absence.
#[allow(dead_code)] // the pins' law: retired from the solver by census, exact at the test tier
#[must_use]
pub const fn alias_phases(period: u64) -> u64 {
    if period == 0 {
        return 0;
    }
    let mut a = period;
    let mut b = ALIAS_GRID;
    while b != 0 {
        let rest = a % b;
        a = b;
        b = rest;
    }
    period / a
}

// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z35 (D38, the per-CPU negative cache): the second
//! memo level's laws at the for-all tier, over the SAME pure core the
//! kernel object builds (mmspa.rs by #[path], the mmspa_core include
//! the Z6 memo theorem already rides). The cache is a direct-mapped
//! array of single words probed before any hash lookup; a slot
//! carries the leaf a walk resolved unlimited under a generation,
//! packed with that generation. What the solver proves, and nothing
//! more:
//!
//!   THE PAIR LAW. For every slot word, leaf, and generation, the
//!   probe hits exactly when the slot is the pair's own word (and is
//!   never the empty slot) — a hit is never broader than the pair it
//!   was filled for.
//!
//!   THE MEMO AGREEMENT. A slot is filled from a walk's answer under
//!   a generation only when that answer is unlimited (root zero);
//!   filled, it hits for exactly the pair whose generation-current
//!   negative memo the first level answers Allow for, and for no
//!   other pair — the second level never answers where the first
//!   would not. One pair a slot cannot carry: (leaf 0, generation 0)
//!   packs to the empty word itself, so that pair misses forever —
//!   the safe direction (the memo path answers), pinned here as the
//!   law's named exception, found by this harness's first CI run.
//!
//!   THE SLOT LAW. Every leaf maps inside the array.
//!
//!   THE STALENESS LAW. A word that hits under one generation never
//!   hits under another — the bump is a complete invalidation.

use crate::mmspa_core::{
    CacheVerdict, PCPU_SLOTS, cache_verdict, memo_value, pcpu_hit, pcpu_pack, pcpu_slot,
};

/// THE PAIR LAW: the biconditional, for every word, leaf, and
/// generation.
#[kani::proof]
fn the_pcpu_slot_hits_exactly_its_own_pair_for_all_words() {
    let slot: u64 = kani::any();
    let leaf: u32 = kani::any();
    let generation: u32 = kani::any();
    let own_word = pcpu_pack(generation, leaf);
    assert!(
        pcpu_hit(slot, leaf, generation) == (slot != 0 && slot == own_word),
        "a hit is exactly the pair's own nonempty word"
    );
    if slot == 0 {
        assert!(!pcpu_hit(slot, leaf, generation), "the empty slot never answers");
    }
}

/// THE MEMO AGREEMENT: the fill condition and the hit set, for every
/// walk answer, leaf, generation, and aliveness state.
#[kani::proof]
fn a_filled_slot_never_answers_broader_than_the_memo_negative() {
    let leaf: u32 = kani::any();
    let other_leaf: u32 = kani::any();
    let generation: u32 = kani::any();
    let other_generation: u32 = kani::any();
    let root: u32 = kani::any();
    let alive: bool = kani::any();
    // The fill the resolver performs after a walk answers `root`
    // under `generation`: a slot only for an unlimited answer.
    let filled = if root == 0 { Some(pcpu_pack(generation, leaf)) } else { None };
    match filled {
        Some(word) => {
            // The first level's verdict for the same walk result: a
            // generation-current negative memo is Allow.
            assert_eq!(
                cache_verdict(Some(memo_value(generation, root)), generation, alive),
                CacheVerdict::Allow
            );
            // The second level answers for exactly this pair — save
            // the pair whose word IS the empty slot (the helper's
            // failure value under the never-bumped generation), which
            // misses forever: a miss, never a broader answer.
            if generation == 0 && leaf == 0 {
                assert!(!pcpu_hit(word, leaf, generation), "the empty word never hits");
            } else {
                assert!(pcpu_hit(word, leaf, generation));
            }
            if other_leaf != leaf || other_generation != generation {
                assert!(
                    !pcpu_hit(word, other_leaf, other_generation),
                    "no other pair hits the filled slot"
                );
            }
        }
        None => {
            // A positive answer never fills: the memo's alive-check
            // path stays the policed leaf's only lane.
            assert_ne!(root, 0);
            assert_ne!(
                cache_verdict(Some(memo_value(generation, root)), generation, alive),
                CacheVerdict::Allow,
                "a positive memo is never the unlimited verdict"
            );
        }
    }
}

/// THE SLOT LAW: every leaf lands inside the array.
#[kani::proof]
fn the_pcpu_slot_function_stays_inside_the_array_for_all_leaves() {
    let leaf: u32 = kani::any();
    assert!(pcpu_slot(leaf) < PCPU_SLOTS, "the slot index is inside the array");
}

/// THE STALENESS LAW: a hit under one generation is a miss under
/// every other — the bump retires every slot at once.
#[kani::proof]
fn a_pcpu_hit_under_one_generation_never_hits_under_another() {
    let slot: u64 = kani::any();
    let leaf: u32 = kani::any();
    let generation: u32 = kani::any();
    let other: u32 = kani::any();
    if generation != other && pcpu_hit(slot, leaf, generation) {
        assert!(!pcpu_hit(slot, leaf, other), "the stale stamp misses");
    }
}

// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z22: the status surface's self_cost pins, split
//! beside display_json_tests.rs at the 600-line LOC law (the
//! sibling-split lineage). The parent's fixture fn shapes ride
//! through the super::* glob exactly like the other siblings.

use super::*;

/// The mirror's block rides the status document's tail
/// (night-frontier-Z22, schema v36): absent is exactly the null form
/// — the honest absence, never a fabricated empty object — and the
/// key's presence answers "this binary publishes the block" even
/// while nothing has sampled (a pre-v36 binary never carries the
/// key, the additive law's own distinction).
#[test]
fn json_self_cost_block_rides_null_while_absent() {
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        None,
        0,
        0,
    );
    let text = json.to_json();
    // The inert lane carries no recwn block (planted false — the
    // additive-field rule), and the mirror's null still rides LAST.
    assert!(
        !text.contains("\"recwn_limits\""),
        "the inert fixture's lane stays absent (the pin's own sanity)"
    );
    assert!(
        text.ends_with(",\"self_cost\":null,\"verdict_bound\":{\"enforce_dl\":{\"insns\":3117,\"exits\":1,\"back_edges\":57,\"atomic_dw\":109,\"helper_calls\":84,\"b2b_calls\":14,\"cfg_cycles\":1,\"loop_bound\":32,\"path_bound\":2536,\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}},\"enforce_ul\":{\"insns\":3102,\"exits\":1,\"back_edges\":60,\"atomic_dw\":109,\"helper_calls\":84,\"b2b_calls\":14,\"cfg_cycles\":1,\"loop_bound\":32,\"path_bound\":2519,\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}}}}"),
        "the mirror block rides before the static census, the bound last"
    );
}

/// night-frontier-Z30 (D31): the status surface's static census pins —
/// the verdict_bound block the binary always carries (a property of
/// the bytes it embeds, never of a session), its figures exactly the
/// census walk pins, the ledger holds, and the verifier battery
/// asserts against the shipped object (the three-way lock's
/// test-tree side). night-frontier-Z32 (D35): the path certificate's
/// three fields ride the same block — the TRUE cycle census, the
/// counted loop's proven trip count, the per-path instruction bound
/// (the exact figure rides the document-tail pin above).
#[test]
fn json_verdict_bound_block_carries_the_static_census() {
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        None,
        0,
        0,
    );
    let text = json.to_json();
    let doc = crate::json::Value::parse_str(&text).expect("the document parses");
    let block = &doc["verdict_bound"];
    // night-frontier-Z35: the per-CPU negative cache's probe and
    // fill moved both programs' mass; each program lost one b2b site
    // to the compiler's tail merge of the ring tails (the ledger's
    // Z35 history row names every number).
    for (prog, insns, backs, atomics, helpers, b2b) in [
        ("enforce_dl", 3117u64, 57u64, 109u64, 84u64, 14u64),
        ("enforce_ul", 3102u64, 60u64, 109u64, 84u64, 14u64),
    ] {
        assert_eq!(
            block[prog]["insns"].as_u64(),
            Some(insns),
            "the static mass"
        );
        assert_eq!(block[prog]["exits"].as_u64(), Some(1), "the merged exit");
        assert_eq!(
            block[prog]["back_edges"].as_u64(),
            Some(backs),
            "the loop census"
        );
        assert_eq!(
            block[prog]["atomic_dw"].as_u64(),
            Some(atomics),
            "the Z18 tie"
        );
        assert_eq!(
            block[prog]["helper_calls"].as_u64(),
            Some(helpers),
            "the helper census"
        );
        assert_eq!(
            block[prog]["b2b_calls"].as_u64(),
            Some(b2b),
            "the callee census"
        );
        assert_eq!(
            block[prog]["cfg_cycles"].as_u64(),
            Some(1),
            "the TRUE cycle census — one counted loop, not the backward jumps"
        );
        assert_eq!(
            block[prog]["loop_bound"].as_u64(),
            Some(32),
            "the counted loop's trip count, read from the latch immediate"
        );
        assert!(
            block[prog]["path_bound"].as_u64().is_some(),
            "the per-path instruction bound rides the wire (the exact figure rides the tail pin)"
        );
    }
}

/// The sampled block shares the depth doc's exact wire law (one
/// block, two documents, one writer): the fold's own numbers ride
/// through the parse lens.
#[test]
fn json_self_cost_block_carries_the_sampled_shape() {
    let mut row = crate::ebpf::limiter::selfcost::SelfCostRowRaw::default();
    row.buckets[4] = 7;
    row.sum_ns = 700;
    let section = crate::ebpf::render::SelfCostSection {
        upload: Some(row),
        download: None,
        sw_upload: None,
        sw_download: None,
    };
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        Some(section),
        0,
        0,
    );
    let doc = crate::json::Value::parse_str(&json.to_json()).unwrap();
    let block = &doc["self_cost"];
    assert_eq!(block["sample_shift"].as_u64(), Some(10));
    assert!(block["download"].is_null(), "the absent half rides null");
    assert_eq!(block["upload"]["samples"].as_u64(), Some(7));
    assert_eq!(block["upload"]["sum_ns"].as_u64(), Some(700));
    assert_eq!(block["upload"]["mean_ns"].as_u64(), Some(100));
    assert_eq!(block["upload"]["min_ns"].as_u64(), Some(1 << 4));
    assert_eq!(block["upload"]["max_ns"].as_u64(), Some((1 << 5) - 1));
    // night-frontier-Z33: seven samples sit below the ladder's first
    // rung — the certificate rides null, the honest absence.
    assert!(block["upload"]["tolerance"].is_null());
    // The unpaired half's Z24 additive tail: null, the honest absence.
    assert!(block["upload"]["self_weight"].is_null());
    assert!(block["upload"]["corrected_sum_ns"].is_null());
    assert!(block["upload"]["corrected_mean_ns"].is_null());
}

/// night-frontier-Z24: the status surface carries the paired half's
/// self_weight and corrected pair — the SAME writer the depth doc
/// rides (one block, two documents, one wire law), the corrected
/// figures the corrected_mean law's own subtraction and division.
#[test]
fn json_self_weight_pair_rides_the_status_surface() {
    let mut raw = crate::ebpf::limiter::selfcost::SelfCostRowRaw::default();
    raw.buckets[4] = 7;
    raw.sum_ns = 700;
    let mut sw = crate::ebpf::limiter::selfcost::SelfCostRowRaw::default();
    sw.buckets[3] = 7;
    sw.sum_ns = 91;
    let section = crate::ebpf::render::SelfCostSection {
        upload: Some(raw),
        download: None,
        sw_upload: Some(sw),
        sw_download: None,
    };
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        Some(section),
        0,
        0,
    );
    let doc = crate::json::Value::parse_str(&json.to_json()).unwrap();
    let half = &doc["self_cost"]["upload"];
    assert_eq!(half["self_weight"]["samples"].as_u64(), Some(7));
    assert_eq!(half["self_weight"]["sum_ns"].as_u64(), Some(91));
    assert_eq!(half["self_weight"]["mean_ns"].as_u64(), Some(13));
    assert_eq!(half["corrected_sum_ns"].as_u64(), Some(609));
    // 609 / 7 = 87 exactly.
    assert_eq!(half["corrected_mean_ns"].as_u64(), Some(87));
}

/// night-frontier-Z33 (D36): the SAME writer, the SAME bytes on the
/// status surface — the certificate rides the sampled half's
/// additive tail (the one-writer law: this document and the depth
/// doc share the wire), and the ladder's first rung is exact (299
/// samples: 99%, its least count 299).
#[test]
fn json_tolerance_certificate_rides_the_status_surface() {
    let mut row = crate::ebpf::limiter::selfcost::SelfCostRowRaw::default();
    row.buckets[10] = 299;
    row.sum_ns = 299 * 1500;
    let section = crate::ebpf::render::SelfCostSection {
        upload: Some(row),
        download: None,
        sw_upload: None,
        sw_download: None,
    };
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        Some(section),
        0,
        0,
    );
    let text = json.to_json();
    assert!(
        text.contains("\"corrected_mean_ns\":null,\"tolerance\":{\"confidence_bp\":9500,\"quantile_bp\":9900,\"samples_required\":299,\"bound_ns\":2048}"),
        "the certificate rides the status document's half tail: {text}"
    );
    let doc = crate::json::Value::parse_str(&text).unwrap();
    let cert = &doc["self_cost"]["upload"]["tolerance"];
    assert_eq!(cert["confidence_bp"].as_u64(), Some(9500));
    assert_eq!(cert["quantile_bp"].as_u64(), Some(9900));
    assert_eq!(cert["samples_required"].as_u64(), Some(299));
    assert_eq!(cert["bound_ns"].as_u64(), Some(2048));
}

/// night-frontier-Z34 (D37): the per-class helper bound rides each
/// enforcement program's object tail — the exact wire (the census's
/// class order, the two enforcement programs' own numbers), the zero
/// classes present (never omitted), and the constants' identity with
/// the published block (the three-way lock's binary side).
#[test]
fn json_helper_bound_rides_the_status_surface() {
    let json = status_json(
        &[],
        &[],
        &[],
        &IdentityMap::new(),
        Some(0),
        &RingReads::absent(),
        &[],
        &inert_recwn(),
        None,
        0,
        0,
    );
    let text = json.to_json();
    let expected_dl = "\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\
         \"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\
         \"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}";
    assert!(
        text.contains(expected_dl.replace(' ', "").as_str()),
        "the enforce_dl helper bound rides the program object's tail: {text}"
    );
    let doc = crate::json::Value::parse_str(&text).expect("the document parses");
    let dl = &doc["verdict_bound"]["enforce_dl"]["helper_bound"];
    assert_eq!(dl["map_lookup"].as_u64(), Some(74));
    assert_eq!(dl["cgroup_id"].as_u64(), Some(33));
    assert_eq!(dl["clock"].as_u64(), Some(5));
    assert_eq!(dl["map_update"].as_u64(), Some(12));
    assert_eq!(dl["setsockopt"].as_u64(), Some(0));
    let ul = &doc["verdict_bound"]["enforce_ul"]["helper_bound"];
    assert_eq!(ul["map_lookup"].as_u64(), Some(74));
    assert_eq!(ul["clock"].as_u64(), Some(5));
    // The bound sits AFTER path_bound on the wire (the append law).
    let tail = "\"path_bound\":2536,\"helper_bound\":{";
    assert!(
        text.contains(tail),
        "the helper bound is the additive tail: {text}"
    );
}

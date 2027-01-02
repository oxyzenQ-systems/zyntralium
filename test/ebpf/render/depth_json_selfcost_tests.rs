// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z22: the depth document's self_cost pins, split
//! beside depth_json_tests.rs at the 600-line LOC law (the
//! sibling-split lineage). The sibling reaches the fixtures
//! through the parent's own tests module (private items are
//! visible across the parent's descendants).

use super::super::Enforcement;
use super::super::depth_json::depth_doc_json;
use super::tests::report_fixture;

use crate::ebpf::limiter::selfcost::SelfCostRowRaw;

/// The mirror's block rides LAST on the document (night-frontier-Z22,
/// the additive law): a doc with no section carries the key as null —
/// the honest absence (no packet has sampled, or a pre-v36 pin),
/// never a fabricated empty object, and scripts predating the field
/// ignore it.
#[test]
fn json_self_cost_block_is_null_while_absent() {
    let doc = depth_doc_json(&[report_fixture(Enforcement::Unlimited)], &[], None, None);
    let text = doc.to_json();
    assert!(
        text.contains("\"self_cost\":null,\"verdict_bound\":{"),
        "the absent mirror block renders as null, the static census follows"
    );
    // The ride-last law, byte-pinned: the static census is the
    // document's final key (night-frontier-Z30, the additive law —
    // the bound is a binary property, always present), and the
    // absent measured block is exactly the null form before it.
    assert!(
        text.ends_with(",\"self_cost\":null,\"verdict_bound\":{\"enforce_dl\":{\"insns\":3117,\"exits\":1,\"back_edges\":57,\"atomic_dw\":109,\"helper_calls\":84,\"b2b_calls\":14,\"cfg_cycles\":1,\"loop_bound\":32,\"path_bound\":2536,\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}},\"enforce_ul\":{\"insns\":3102,\"exits\":1,\"back_edges\":60,\"atomic_dw\":109,\"helper_calls\":84,\"b2b_calls\":14,\"cfg_cycles\":1,\"loop_bound\":32,\"path_bound\":2519,\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}}}}"),
        "the static census rides the depth doc's true tail"
    );
}

/// night-frontier-Z30 (D31): the depth document's static census pins —
/// the SAME writer the status surface rides (one block, two
/// documents, one wire law), the figures the census walk pins and
/// the ledger holds. night-frontier-Z32 (D35): the path certificate's
/// three fields ride the same block — the TRUE cycle census, the
/// counted loop's proven trip count, the per-path instruction bound.
#[test]
fn json_verdict_bound_block_carries_the_static_census() {
    let doc = depth_doc_json(&[report_fixture(Enforcement::Unlimited)], &[], None, None);
    let text = doc.to_json();
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    let block = &parsed["verdict_bound"];
    assert_eq!(block["enforce_dl"]["insns"].as_u64(), Some(3117));
    assert_eq!(block["enforce_ul"]["insns"].as_u64(), Some(3102));
    assert_eq!(block["enforce_dl"]["back_edges"].as_u64(), Some(57));
    assert_eq!(block["enforce_ul"]["back_edges"].as_u64(), Some(60));
    assert_eq!(block["enforce_dl"]["atomic_dw"].as_u64(), Some(109));
    assert_eq!(block["enforce_ul"]["atomic_dw"].as_u64(), Some(109));
    assert_eq!(block["enforce_ul"]["b2b_calls"].as_u64(), Some(14));
    // The path certificate's three fields ride the same block.
    assert_eq!(block["enforce_dl"]["cfg_cycles"].as_u64(), Some(1));
    assert_eq!(block["enforce_ul"]["cfg_cycles"].as_u64(), Some(1));
    assert_eq!(block["enforce_dl"]["loop_bound"].as_u64(), Some(32));
    assert_eq!(block["enforce_ul"]["loop_bound"].as_u64(), Some(32));
    assert_eq!(block["enforce_dl"]["path_bound"].as_u64(), Some(2536));
    assert_eq!(block["enforce_ul"]["path_bound"].as_u64(), Some(2519));
}

/// The sampled block's wire shape, byte-pinned through the parse
/// lens: the cadence word, the count that IS the buckets, the exact
/// mass, the floored mean, and the bucket-bounded bounds — the
/// laws' own numbers, not prose.
#[test]
fn json_self_cost_block_carries_the_sampled_shape() {
    let mut row = SelfCostRowRaw::default();
    // Three samples: 4096 ns (bucket 12), 4096 ns (bucket 12),
    // 2_000_000 ns (bucket 20 — 2^20=1048576 covers it... no: log2
    // of 2e6 is 20 (2^20=1048576 <= 2000000 < 2097152), bucket 20).
    row.buckets[12] = 2;
    row.buckets[20] = 1;
    row.sum_ns = 4096 + 4096 + 2_000_000;
    let section = crate::ebpf::render::SelfCostSection {
        download: Some(row),
        upload: None,
        sw_download: None,
        sw_upload: None,
    };
    let doc = depth_doc_json(
        &[report_fixture(Enforcement::Unlimited)],
        &[],
        None,
        Some(&section),
    );
    let text = doc.to_json();
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    let block = &parsed["self_cost"];
    assert_eq!(block["sample_shift"].as_u64(), Some(10));
    assert_eq!(block["download"]["samples"].as_u64(), Some(3));
    assert_eq!(block["download"]["sum_ns"].as_u64(), Some(2_008_192));
    assert_eq!(block["download"]["mean_ns"].as_u64(), Some(669_397));
    assert_eq!(block["download"]["min_ns"].as_u64(), Some(1 << 12));
    assert_eq!(block["download"]["max_ns"].as_u64(), Some((1 << 21) - 1));
    // night-frontier-Z33: three samples sit below the ladder's first
    // rung (299) — the certificate rides null, the honest absence.
    assert!(block["download"]["tolerance"].is_null());
    assert!(
        text.contains("\"upload\":null"),
        "the absent upload half rides null inside the present block"
    );
    // The buckets array rides whole: 32 counters, the two nonzero
    // ones in their seats.
    let buckets = match &block["download"]["buckets"] {
        crate::json::Value::Arr(items) => items.len(),
        other => panic!("buckets must ride as an array, got {other:?}"),
    };
    assert_eq!(buckets, 32);
    // The Z24 additive tail on the UNPAIRED half: the self_weight
    // half and the corrected pair ride NULL — the honest absence the
    // section's pairing law answered, never zero-as-fact.
    assert!(
        text.contains("\"self_weight\":null"),
        "the unpaired half's self_weight rides null"
    );
    assert!(
        text.contains("\"corrected_sum_ns\":null"),
        "the unpaired half's corrected_sum_ns rides null"
    );
    assert!(
        text.contains("\"corrected_mean_ns\":null"),
        "the unpaired half's corrected_mean_ns rides null"
    );
}

/// night-frontier-Z24: the paired half's wire shape — the
/// self_weight half rides the SAME shape as the outer half (its own
/// nested tail null), the corrected pair is the exact removal the
/// corrected_mean law computes, and the section's pairing law
/// refuses a count mismatch outright (the anomaly rides null, never
/// a corrected figure born from mismatched populations).
#[test]
fn json_self_weight_pair_rides_the_z24_shape() {
    let mut raw = SelfCostRowRaw::default();
    raw.buckets[12] = 2;
    raw.buckets[20] = 1;
    raw.sum_ns = 4096 + 4096 + 2_000_000; // 3 samples, 2_008_192 ns
    let mut sw = SelfCostRowRaw::default();
    sw.buckets[6] = 3; // 3 samples, the instrument's own ~100ns class
    sw.sum_ns = 300;
    // Paired: the corrected pair is born (2008192-300 = 2007892;
    // /3 = 669297 floored). The section is built through from_rows —
    // the pairing law's own home, never a literal that bypasses it.
    let section = crate::ebpf::render::SelfCostSection::from_rows(Some(raw), None, Some(sw), None)
        .expect("a live raw half builds a section");
    let doc = depth_doc_json(
        &[report_fixture(Enforcement::Unlimited)],
        &[],
        None,
        Some(&section),
    );
    let text = doc.to_json();
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    let half = &parsed["self_cost"]["download"];
    assert_eq!(half["self_weight"]["samples"].as_u64(), Some(3));
    assert_eq!(half["self_weight"]["sum_ns"].as_u64(), Some(300));
    assert_eq!(half["self_weight"]["mean_ns"].as_u64(), Some(100));
    assert!(
        half["self_weight"]["self_weight"].is_null(),
        "the nested probe's nested probe is a regress the shape refuses"
    );
    assert_eq!(half["corrected_sum_ns"].as_u64(), Some(2_007_892));
    assert_eq!(half["corrected_mean_ns"].as_u64(), Some(669_297));

    // Unpaired: a sw row whose count disagrees with its raw
    // counterpart is the anomaly the pairing law refuses — the
    // corrected pair rides null, never a mixed-population figure.
    // from_rows is the law's home: the refusal happens here.
    let mut sw_bad = SelfCostRowRaw::default();
    sw_bad.buckets[6] = 2;
    sw_bad.sum_ns = 200;
    let section =
        crate::ebpf::render::SelfCostSection::from_rows(Some(raw), None, Some(sw_bad), None)
            .expect("the raw half lives on — the sw refusal is per-direction");
    let doc = depth_doc_json(
        &[report_fixture(Enforcement::Unlimited)],
        &[],
        None,
        Some(&section),
    );
    let text = doc.to_json();
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    let half = &parsed["self_cost"]["download"];
    assert!(
        half["self_weight"].is_null(),
        "the mismatched sw half rides null (the pairing law)"
    );
    assert!(half["corrected_sum_ns"].is_null());
    assert!(half["corrected_mean_ns"].is_null());
    // The raw half is untouched by its sw partner's refusal — the
    // raw figures stay exactly the v36 wire's own numbers.
    assert_eq!(half["samples"].as_u64(), Some(3));
    assert_eq!(half["mean_ns"].as_u64(), Some(669_397));
}

/// night-frontier-Z33 (D36): the certificate rides the depth doc's
/// sampled half as the additive tail — the rung the count reaches
/// (733 samples: the 99.5% rung, its exact least count 598), the
/// bound the row dominates (bucket 10's ceiling, 2048 ns), both
/// levels in basis points, the wire position after corrected_mean_ns
/// (existing keys never move); the nested self-weight half carries
/// null (the instrument's weight is not a verdict population); the
/// top rung saturates (29956 samples: 99.99%); the clamped bucket
/// (31) refuses a bound outright.
#[test]
fn json_tolerance_certificate_rides_the_depth_doc() {
    let row_with = |samples: u64, bucket: usize| {
        let mut row = SelfCostRowRaw::default();
        row.buckets[bucket] = samples;
        row.sum_ns = samples * 1500;
        row
    };
    let section = crate::ebpf::render::SelfCostSection::from_rows(
        Some(row_with(733, 10)),
        Some(row_with(29_956, 8)),
        Some(row_with(733, 9)),
        None,
    )
    .expect("sampled halves");
    let doc = depth_doc_json(
        &[report_fixture(Enforcement::Unlimited)],
        &[],
        None,
        Some(&section),
    );
    let text = doc.to_json();
    assert!(
        // The paired sw row carries the same mass (the fixture's own
        // sum), so the corrected mean reads zero — the certificate rides
        // behind it at the tail.
        text.contains("\"corrected_mean_ns\":0,\"tolerance\":{\"confidence_bp\":9500,\"quantile_bp\":9950,\"samples_required\":598,\"bound_ns\":2048}"),
        "the certificate rides the half's additive tail after the corrected pair: {text}"
    );
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    let half = &parsed["self_cost"]["download"];
    assert_eq!(half["tolerance"]["confidence_bp"].as_u64(), Some(9500));
    assert_eq!(half["tolerance"]["quantile_bp"].as_u64(), Some(9950));
    assert_eq!(half["tolerance"]["samples_required"].as_u64(), Some(598));
    assert_eq!(half["tolerance"]["bound_ns"].as_u64(), Some(2048));
    // The paired self-weight half: its own certificate stays null.
    assert!(half["self_weight"]["tolerance"].is_null());
    // The upload half saturates the ladder at the top rung.
    let up = &parsed["self_cost"]["upload"];
    assert_eq!(up["tolerance"]["quantile_bp"].as_u64(), Some(9999));
    assert_eq!(up["tolerance"]["samples_required"].as_u64(), Some(29_956));
    assert_eq!(up["tolerance"]["bound_ns"].as_u64(), Some(1 << 9));
    // The clamped bucket states no ceiling: no certificate.
    let clamped =
        crate::ebpf::render::SelfCostSection::from_rows(Some(row_with(733, 31)), None, None, None)
            .expect("a sampled half");
    let clamped_doc = depth_doc_json(
        &[report_fixture(Enforcement::Unlimited)],
        &[],
        None,
        Some(&clamped),
    )
    .to_json();
    assert!(
        clamped_doc.contains("\"corrected_mean_ns\":null,\"tolerance\":null"),
        "the clamped bucket refuses a bound: {clamped_doc}"
    );
}

/// night-frontier-Z34 (D37): the SAME writer, the SAME bytes on the
/// depth document — the helper bound rides the enforcement program
/// objects' tails exactly as the status document carries them.
#[test]
fn json_helper_bound_rides_the_depth_doc() {
    let doc = depth_doc_json(&[report_fixture(Enforcement::Unlimited)], &[], None, None);
    let text = doc.to_json();
    assert!(
        text.contains(
            "\"helper_bound\":{\"map_lookup\":74,\"map_update\":12,\"map_delete\":1,\
             \"packet_read\":2,\"socket_cookie\":2,\"setsockopt\":0,\"sock_ops_flags\":0,\
             \"cgroup_id\":33,\"ecn_set_ce\":1,\"sk_storage\":2,\"clock\":5}"
                .replace(' ', "")
                .as_str(),
        ),
        "the depth doc carries the enforce programs' helper bound: {text}"
    );
    let parsed = crate::json::Value::parse_str(&text).expect("the document parses");
    assert_eq!(
        parsed["verdict_bound"]["enforce_ul"]["helper_bound"]["cgroup_id"].as_u64(),
        Some(33)
    );
    assert_eq!(
        parsed["verdict_bound"]["enforce_ul"]["helper_bound"]["clock"].as_u64(),
        Some(5)
    );
}

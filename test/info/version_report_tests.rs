// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The version report's oracle suite (`-V`), split from src/info/mod.rs
//! under the tree's split-test convention (the signature_tests
//! precedent): one cfg(test) child module, the tests compiled only in
//! the test build. Every pin here is a contract the docs restate.

use super::*;

/// night-dragon-maintenance-8 contract: the version report's body
/// reaches the terminal in the DEFAULT terminal color — the estate
/// siblings (zejtron, zylaxion, cosmostrix) print their build
/// facts plain, and the field report was the whole body grey
/// below the description (one grey() wrap spanning six lines).
/// The payload pins the split: the body carries no ANSI escape
/// bytes at all, on every color capability, and the brand header
/// is the only colored surface this report emits.
#[test]
fn version_report_body_color_law() {
    // night-dragon-maintenance-8 estate parity, as amended by the
    // owner's night-signature-advanced-1 green mark: the -V body
    // stays in the DEFAULT terminal color EXCEPT the one body line
    // the owner marked — the Depth-matrix status line, which rides
    // the estate's status green on a color-capable surface. The
    // law's mechanical shape: every line except the Depth-matrix
    // line carries zero ANSI escapes (the color layer's
    // single-line-wrap refusal keeps one painted line from
    // bleeding into its siblings); the Depth-matrix line itself is
    // the only line allowed to carry them, and whether it does is
    // the color capability's call (plain when piped/mono).
    let (_header, body) = version_report_payload();
    for line in body.lines() {
        if line.starts_with("Depth-matrix: ") {
            continue;
        }
        assert!(
            !line.contains('\x1b'),
            "only the Depth-matrix line may carry color — this line leaked escapes: {line}"
        );
    }
}

/// NIGHT-blade-4 contract: the license line exists as ONE
/// contiguous literal (LICENSE_LINE) — the release pipeline's
/// AVX-512 legs grep exactly those bytes out of `strings` on
/// artifacts whose baseline the runner cannot execute. The
/// literal is pinned verbatim here so a drifted line fails in
/// the unit run, not on a release day.
#[test]
fn license_line_is_the_contiguous_bytes_the_release_probe_greps() {
    assert_eq!(
        LICENSE_LINE,
        "License: AGPL-3.0-only OR LicenseRef-Commercial"
    );
}

/// NIGHT-hunt-6 contract: the version report carries the Build-time
/// line between Build and Copyright (cosmostrix parity), and every
/// documented line is present exactly once.
#[test]
fn version_report_carries_build_time_line() {
    let body = version_body();
    for line in [
        "Build-time: ",
        "Copyright (c) 2025-2027 rezky_nightky (oxyzenQ)",
        "License: AGPL-3.0-only OR LicenseRef-Commercial",
        "Source: https://github.com/oxyzenQ-systems/zyntralium",
    ] {
        let count = body.lines().filter(|l| l.contains(line)).count();
        assert_eq!(count, 1, "line must appear exactly once: {line}");
    }
    // Ordering: Build-time sits directly after the Build line.
    let lines: Vec<&str> = body.lines().collect();
    let build_idx = lines
        .iter()
        .position(|l| l.starts_with("Build: "))
        .expect("Build: line present");
    assert!(
        lines[build_idx + 1].starts_with("Build-time: "),
        "Build-time must follow Build, got: {}",
        lines[build_idx + 1]
    );
}

/// NIGHT-dinner-4 contract: the Signature line appears exactly
/// once, directly after Build-time, and is the lane-honest one of
/// the two documented lines — a full-life build (source-built or
/// prebuilt lanes: the objects are embedded either way)
/// carries "Pure eBPF builtin", a dormant build carries "eBPF
/// dormant" and never the claim it cannot back. The lane detail
/// itself stays the doctor's answer (build_flavor / ebpf_lane).
#[test]
fn signature_line_is_pinned_after_build_time_and_lane_honest() {
    let body = version_body();
    let count = body
        .lines()
        .filter(|l| l.starts_with("Signature: "))
        .count();
    assert_eq!(count, 1, "the Signature line must appear exactly once");
    let lines: Vec<&str> = body.lines().collect();
    let time_idx = lines
        .iter()
        .position(|l| l.starts_with("Build-time: "))
        .expect("Build-time line present");
    // The Signature line materializes from the masked layers and
    // must be the lane-honest one: the dormant stamp — and only
    // it — flips the claim (night-signature-advanced-1 keeps the
    // NIGHT-dinner-4 law; only the at-rest encoding changed).
    let expected = signature_line();
    assert_eq!(
        lines[time_idx + 1],
        expected,
        "the Signature line must follow Build-time"
    );
    let lane = ebpf_lane();
    assert!(
        [
            "source-built",
            "registry-prebuilt",
            "release-prebuilt",
            "dormant (not compiled)"
        ]
        .contains(&lane),
        "lane must be one of the documented values, got: {lane}"
    );
    let claim = expected
        .strip_prefix("Signature: ")
        .and_then(|rest| rest.split_once(" — "))
        .map(|(head, _)| head)
        .expect("Signature line carries the claim prefix");
    assert_eq!(
        claim,
        match lane {
            "dormant (not compiled)" => "eBPF dormant",
            _ => "Pure eBPF builtin",
        }
    );
    // The materialized manifest carries the owner identity, yearless
    // since night-ux-orion-3 (a year belongs at the front of the
    // Copyright line, never dangling after the identity — the
    // runtime surface the masked layers exist to feed).
    assert!(
        expected.ends_with("Official Build by rezky_nightky (oxyzenQ)"),
        "the materialized manifest must end with the owner identity: {expected}"
    );
}

/// night-signature-advanced-1 contract: the Depth-matrix line sits
/// directly after the Signature line, exactly once, and carries the
/// token groups in order (fp, status, depth-verdict, anchor,
/// layers, the coverage hint, commit-sig). This is
/// the surface a script greps (`zyntralium -V | grep Depth-matrix`),
/// so its shape is pinned like the License line's.
#[test]
fn depth_matrix_line_is_pinned_after_signature() {
    let body = version_body();
    let lines: Vec<&str> = body.lines().collect();
    let sig_idx = lines
        .iter()
        .position(|l| l.starts_with("Signature: "))
        .expect("Signature line present");
    let depth = lines.get(sig_idx + 1).copied().unwrap_or("");
    assert!(
        depth.contains("Depth-matrix: "),
        "depth line follows Signature: {depth}"
    );
    let count = body
        .lines()
        .filter(|l| l.contains("Depth-matrix: "))
        .count();
    assert_eq!(count, 1, "the Depth-matrix line must appear exactly once");
    // Token order: fp, then status, then anchor, then layers, then
    // the runtime-coverage hint, then the d5 commit-signature
    // state (night-focus-1: the field appends AFTER the pinned
    // layers suffix, so the line's leading shape stays
    // byte-stable for the token parsers).
    let fp_pos = depth.find(" fp=").expect("fp token");
    let status_pos = depth.find(" status=").expect("status token");
    let verdict_pos = depth.find(" depth-verdict=").expect("depth-verdict token");
    let anchor_pos = depth.find(" anchor=b3:").expect("anchor token");
    let layers_pos = depth.find(" layers=").expect("layers token");
    let commit_sig_pos = depth.find(" commit-sig=").expect("commit-sig token");
    assert!(
        fp_pos < status_pos
            && status_pos < verdict_pos
            && verdict_pos < anchor_pos
            && anchor_pos < layers_pos
            && layers_pos < commit_sig_pos
    );
    assert!(
        depth.contains(
            "layers=d0:masked-words,d1:masked-words,d2:dual-fingerprint,d3:blake3-anchor"
        )
    );
    // night-critical-estate: the count field is the ladder's own
    // verdict over six depths — `N/6`, N between 0 and 6 — and
    // it must EQUAL the count the same ladder reports through
    // `zyntralium sig` (one evaluation, two surfaces).
    let count = &depth[verdict_pos + " depth-verdict=".len()..anchor_pos];
    assert!(
        count.len() == 3
            && count.ends_with("/6")
            && count.as_bytes()[0].is_ascii_digit()
            && count.as_bytes()[0] <= b'6',
        "depth-verdict must be N/6: {count}"
    );
    // The constant coverage hint: the same bytes on every build
    // state (a script can strip it without knowing the lane).
    assert!(
        depth.contains(" (runtime depths; d4/d5 ride zyntralium sig) commit-sig="),
        "the coverage hint must be state-independent: {depth}"
    );
    // night-critical-estate: the d5 field is the canonical token
    // set — `verified:<keyid>`, `unsigned`, `no-vcs`, or
    // `refused`, and nothing else. The pin takes the SET, not one
    // environment's value: a maintainer-signed HEAD stamps
    // `verified:9877FF11433117A3`, an unsigned research HEAD
    // stamps `unsigned`, a registry build without evidence
    // stamps `no-vcs`, a stale evidence file stamps `refused`.
    let commit_sig = &depth[commit_sig_pos + " commit-sig=".len()..];
    assert!(
        ["verified:9877FF11433117A3", "unsigned", "no-vcs", "refused"].contains(&commit_sig),
        "the d5 field must be one of the canonical tokens: {commit_sig}"
    );
    assert_eq!(
        count,
        format!(
            "{}/6",
            crate::info::sig_ladder::evaluate(&provenance_view()).depths_passed()
        ),
        "the -V count and the sig ladder's count are one evaluation"
    );
    assert!(
        depth.starts_with("Depth-matrix: fp=") && !depth.starts_with("Depth-matrix: commit-sig="),
        "the leading shape stays byte-stable: {depth}"
    );
}

/// night-signature-advanced-1 contract: the Copyright line carries
/// the materialized authors string — the same single provenance
/// pass the Signature line rides — exactly once, in its documented
/// position after the Depth-matrix line.
#[test]
fn copyright_line_is_pinned_after_depth_matrix() {
    let body = version_body();
    let lines: Vec<&str> = body.lines().collect();
    let depth_idx = lines
        .iter()
        .position(|l| l.contains("Depth-matrix: "))
        .expect("Depth-matrix line present");
    assert!(
        lines[depth_idx + 1].starts_with("Copyright (c) 2025-2027 rezky_nightky (oxyzenQ)"),
        "Copyright must follow Depth-matrix, got: {}",
        lines[depth_idx + 1]
    );
}

/// NIGHT-dinner-4 contract: the two retired lines stay retired.
/// `Architecture:` moved its story into the Signature line and
/// docs/OQS_ZADC_ARCHITECTURE.md; `eBPF objects:` moved its
/// lane disclosure into `zyntralium doctor`. Either string coming
/// back is a silent revert of a deliberate owner call and fails
/// here, not in the wild.
#[test]
fn retired_architecture_and_ebpf_objects_lines_stay_retired() {
    let body = version_body();
    for retired in ["Architecture: ", "eBPF objects: "] {
        assert!(
            !body.lines().any(|l| l.starts_with(retired)),
            "retired line must not return: {retired}"
        );
    }
}

/// NIGHT-hunt-6 contract: the stamped build time is either the
/// documented degraded "unknown" (host clock unreadable at build
/// time) or matches the ISO 8601 `YYYY-MM-DD HH:MMZ` shape
/// (night-pro-1, the estate-wide format) with a plausible year.
/// A malformed stamp (e.g. an accidental local-time format with
/// an offset suffix) fails here, not in the wild.
#[test]
fn build_time_stamp_shape_is_iso8601_yyyy_mm_dd_hh_mm_z() {
    let stamp = build_time();
    if stamp == "unknown" {
        return; // degraded path, documented
    }
    assert!(
        stamp.ends_with('Z'),
        "stamp must carry the Z suffix: {stamp}"
    );
    let core = stamp.strip_suffix('Z').expect("suffix checked above");
    // Shape: YYYY-MM-DD then space then HH:MM (2-digit, zero-padded).
    let (date, time) = core
        .split_once(' ')
        .unwrap_or_else(|| panic!("date and time must be space-separated: {stamp}"));
    let date_parts: Vec<&str> = date.split('-').collect();
    assert_eq!(date_parts.len(), 3, "date must be YYYY-MM-DD: {stamp}");
    let (year, month, day) = (
        date_parts[0].parse::<u32>().unwrap_or(0),
        date_parts[1].parse::<u32>().unwrap_or(0),
        date_parts[2].parse::<u32>().unwrap_or(0),
    );
    assert_eq!(date_parts[0].len(), 4, "year must be 4 digits: {stamp}");
    assert_eq!(date_parts[1].len(), 2, "month must be 2 digits: {stamp}");
    assert_eq!(date_parts[2].len(), 2, "day must be 2 digits: {stamp}");
    assert!(year >= 2026, "year implausibly old: {stamp}");
    assert!((1..=12).contains(&month), "month out of range: {stamp}");
    assert!((1..=31).contains(&day), "day out of range: {stamp}");
    // Time is HH:MM — two 2-digit fields, hour and minute in range.
    let time_parts: Vec<&str> = time.split(':').collect();
    assert_eq!(time_parts.len(), 2, "time must be HH:MM: {stamp}");
    assert_eq!(time_parts[0].len(), 2, "hour must be 2 digits: {stamp}");
    assert_eq!(time_parts[1].len(), 2, "minute must be 2 digits: {stamp}");
    let hour = time_parts[0].parse::<u32>().unwrap_or(99);
    let minute = time_parts[1].parse::<u32>().unwrap_or(99);
    assert!(hour <= 23, "hour out of range: {stamp}");
    assert!(minute <= 59, "minute out of range: {stamp}");
}

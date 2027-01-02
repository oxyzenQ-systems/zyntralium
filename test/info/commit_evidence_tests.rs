// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The embedded commit-sig evidence's oracle suite
//! (night-critical-estate). The test build embeds the tree's own
//! evidence file — every check below runs against the real blob, the
//! real build-time stamp, and the real tracked file, never a mock.

use super::*;

/// The maintainer's long key id — the pin's tail, the id the docs
/// publish (the same value commands/sig_commit_sig.rs reads).
const PINNED_KEYID: &str = "9877FF11433117A3";

/// The tree carries an evidence file, so the test build embedded it
/// and the blob hashes to its build-time digest — the integrity check
/// is the real one (a patched blob would answer false here).
#[test]
fn the_embedded_evidence_is_intact_in_this_build() {
    assert!(
        commit_evidence_present(),
        "the tree carries assets/gpg/commit-sig.evidence"
    );
    assert!(
        commit_evidence_intact(),
        "the embedded blob must hash to its build-time digest"
    );
    assert_eq!(commit_evidence_b3().len(), 64);
}

/// The stamped fields are the evidence's own shape: a 40-hex commit,
/// the pinned signer's long key id, a 64-hex source-tree digest, an
/// ISO 8601 UTC timestamp. (The specific commit is NOT pinned here —
/// scripts/dev/stamp-release.sh re-stamps it per release; the three
/// signature-assets sidecars pin the file's bytes instead.)
#[test]
fn the_stamped_fields_carry_the_evidence_shape() {
    let commit = commit_evidence_commit().expect("the build stamped the evidence commit");
    assert_eq!(commit.len(), 40, "a full git object id: {commit}");
    assert!(
        commit
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(
        commit_evidence_signer_keyid(),
        Some(PINNED_KEYID),
        "the pinned maintainer key"
    );
    let tree = commit_evidence_source_tree_b3().expect("the build stamped the source-tree digest");
    assert_eq!(tree.len(), 64, "a blake3 digest: {tree}");
    assert!(
        commit_evidence_timestamp().is_some_and(|t| t.ends_with('Z') && t.len() == 20),
        "ISO 8601 UTC: {:?}",
        commit_evidence_timestamp()
    );
}

/// The embedded blob IS the tracked file: its digest equals a fresh
/// blake3 over `assets/gpg/commit-sig.evidence` read from the
/// manifest dir — the out-of-band comparison docs/PROVENANCE.md
/// promises a consumer (`b3sum` of the signed tree's file equals the
/// `sig` report's evidence digest).
#[test]
fn the_embedded_blob_is_the_tracked_file() {
    let tracked =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/gpg/commit-sig.evidence");
    let bytes = std::fs::read(&tracked).expect("the tracked evidence file is readable");
    assert_eq!(
        commit_evidence_b3(),
        blake3::hash(&bytes).to_hex().to_string(),
        "the embedded blob and the tracked file must be the same bytes"
    );
}

/// The D5 policy's integrity check and this module agree — one
/// answer, two readers (the policy re-exports nothing; it calls the
/// same function).
#[test]
fn the_policy_and_the_evidence_lane_share_one_integrity_answer() {
    let (passed, detail) = crate::commands::sig_commit_sig::commit_signature_verdict(
        &format!(
            "verified-evidence:{}",
            crate::commands::sig_commit_sig::PINNED_MAINTAINER_KEY_FPR
        ),
        "unknown",
    );
    if commit_evidence_intact() {
        assert!(passed, "{detail}");
    } else {
        assert!(!passed, "{detail}");
    }
}

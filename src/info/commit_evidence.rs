// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-critical-estate: the embedded commit-sig evidence — the
//! runtime half of the registry-build D5 lane.
//!
//! THE GAP this module closes: the D5 depth (the commit-signature
//! binding, night-solid-defense-2) verified HEAD at build time — and
//! a crates.io install has no HEAD. The registry tarball carries no
//! `.git`, so every `cargo install zyntralium` build stamped `no-vcs`
//! and the sixth depth could never pass on the channel most users
//! install through. The evidence file (`assets/gpg/commit-sig.evidence`,
//! written by scripts/dev/stamp-release.sh for a SIGNED release
//! commit) rides the tarball, and the build verifies it WITHOUT git:
//! build/evidence.rs rebuilds the signed commit object from the
//! embedded bytes, checks it hashes to the commit the evidence names
//! (git's own object-id law, restated in build/sha1.rs), and verifies
//! the OpenPGP signature over that object against the repo's pinned
//! public key in an isolated keyring. This module embeds the verified
//! bytes and their fields in the binary.
//!
//! WHAT THE RUNTIME CHECKS, and what it does not: the runtime does
//! NOT re-run gpg (no new dependency, no keyring on the user's
//! machine, no `gpg` binary requirement on a host that never asked
//! for one). The runtime checks the INTEGRITY of what was embedded —
//! blake3 over the embedded blob against the build's own digest
//! stamp — and the CONSISTENCY of the scalar fields against the
//! commit the binary claims (the sig ladder's D5 row refuses a
//! binary whose evidence names another commit). The cryptographic
//! verdict itself is the build's, made in the build's isolated
//! keyring, and docs/PROVENANCE.md states that split plainly: a
//! consumer who wants to re-verify the signature out of band takes
//! the evidence file from the signed source tree (`b3sum
//! assets/gpg/commit-sig.evidence` equals the blob digest the `sig`
//! report prints) and runs the verification docs/PROVENANCE.md
//! records. The embedded blob is the same bytes, sealed by the same
//! law the eBPF object digests carry — one tier up the stack.
//!
//! Fail-closed on every seam: a blob without a digest stamp (a build
//! whose script never stamped), a stamp without the blob (an evidence
//! file removed after the stamp), and a blob that does not hash to
//! its stamp (bytes patched after the build) all answer `false` from
//! [`commit_evidence_intact`], and the D5 row refuses by name.

/// The staged evidence bytes — build/gpg.rs copies the tracked file
/// to OUT_DIR and this include reads the copy. An EMPTY string when
/// the build carried no evidence (the old-source case embeds the
/// absence, never a stale copy from an earlier build).
const EMBEDDED: &str = include_str!(concat!(env!("OUT_DIR"), "/commit_evidence.json"));

/// The build's blake3 over the bytes it embedded. `None` when the
/// build carried no evidence (the stamp is emitted only with a blob).
const STAMPED_B3: Option<&str> = option_env!("ZYNTRALIUM_COMMIT_EVIDENCE_B3");

/// Lowercase hex of blake3 over the embedded blob — the value an
/// out-of-band consumer compares against `b3sum
/// assets/gpg/commit-sig.evidence` in the signed source tree.
#[must_use]
pub(crate) fn commit_evidence_b3() -> String {
    blake3::hash(EMBEDDED.as_bytes()).to_hex().to_string()
}

/// Did the embedded evidence ride the build intact? The stamp and
/// the blob must agree in BOTH directions: a stamp requires a
/// non-empty blob hashing to it, and no stamp requires no blob.
#[must_use]
pub(crate) fn commit_evidence_intact() -> bool {
    match STAMPED_B3 {
        Some(stamped) => !EMBEDDED.is_empty() && commit_evidence_b3() == stamped,
        None => EMBEDDED.is_empty(),
    }
}

/// Whether the build embedded an evidence file at all.
#[must_use]
pub(crate) fn commit_evidence_present() -> bool {
    !EMBEDDED.is_empty()
}

/// The commit the evidence names (40-hex), when the build stamped
/// the fields of a parseable evidence file.
#[must_use]
pub(crate) fn commit_evidence_commit() -> Option<&'static str> {
    option_env!("ZYNTRALIUM_COMMIT_EVIDENCE_COMMIT")
}

/// The signer's long key id the evidence names (16-hex).
#[must_use]
pub(crate) fn commit_evidence_signer_keyid() -> Option<&'static str> {
    option_env!("ZYNTRALIUM_COMMIT_EVIDENCE_KEYID")
}

/// The source-tree digest the evidence names (64-hex blake3).
#[must_use]
pub(crate) fn commit_evidence_source_tree_b3() -> Option<&'static str> {
    option_env!("ZYNTRALIUM_COMMIT_EVIDENCE_TREE_B3")
}

/// The evidence's signing timestamp (ISO 8601 UTC).
#[must_use]
pub(crate) fn commit_evidence_timestamp() -> Option<&'static str> {
    option_env!("ZYNTRALIUM_COMMIT_EVIDENCE_TIMESTAMP")
}

#[cfg(test)]
#[path = "../../test/info/commit_evidence_tests.rs"]
mod commit_evidence_tests;

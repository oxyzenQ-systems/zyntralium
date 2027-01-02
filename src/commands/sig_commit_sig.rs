// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The D5 commit-signature policy (night-solid-defense-2): the
//! runtime half of the GPG commit binding, pure over the build-time
//! stamp so every verdict class is unit-testable without a keyring.
//!
//! The gap this row closes (the supply-chain hole the owner's
//! adversarial review named): D0-D2 prove the ownership claim, D3
//! fingerprints the whole image, D4 seals the embedded kernel
//! objects — but the `commit` line the report carries was a CLAIM,
//! not a bound fact. A binary swapped on the release channel
//! replays its own claims and the ladder had no row that could
//! disagree. D5 closes exactly that: build.rs verified the commit
//! the binary was built from against the PINNED maintainer public
//! key (the repo's own tracked copy, imported into an isolated
//! throwaway keyring — never the building user's), and this row
//! turns that verdict into the ladder's sixth depth. The
//! out-of-band twin: a consumer who verified the maintainer key
//! (keyservers, GitHub, docs/VERIFY_RELEASE.md) verifies the SIGNED
//! TAG the release was cut from, the tag names the commit, and D5
//! proves the binary really was built from a commit signed by that
//! same key — the chain from key to tag to commit to binary closes
//! with no channel left to MITM silently.
//!
//! The pinned fingerprint is the SAME file build/gpg.rs reads —
//! `include_str!` on both sides, one source of truth, zero drift
//! between the verifier and the reporter.

/// The maintainer's pinned primary key fingerprint (ed25519,
/// `42A3798A67CAA831A6B3A9269877FF11433117A3`, long id
/// `9877FF11433117A3` — the identity that signs the release
/// archives per docs/VERIFY_RELEASE.md). Single-sourced from
/// `assets/gpg/pinned-maintainer-fpr.txt` (no trailing newline: the
/// include is the value).
pub(crate) const PINNED_MAINTAINER_KEY_FPR: &str =
    include_str!("../../assets/gpg/pinned-maintainer-fpr.txt");

/// The D5 verdict: `(passed, detail)` for the sig ladder's
/// commit-signature row. Every state of the build-time stamp maps to
/// an honest sentence; only a verified match against the pinned
/// fingerprint passes — unsigned, foreign-key, broken, missing,
/// refused and unknown all fail, naming their shape (the estate's
/// fails-by-name law). The ROW WORD for every non-pass state is
/// `refused` (night-critical-estate: the depth did not verify, and
/// the report says so — `FAIL` is reserved for the integrity depths'
/// tamper class; the renderer owns the word, this policy owns the
/// sentence).
///
/// night-critical-estate widened the grammar with the evidence lanes
/// (build/gpg.rs's fallback order):
///
///   `verified-evidence:<fpr>` — no VCS checkout at build time
///       (a registry tarball, a source export) and the embedded
///       evidence verified against the pinned key. Passes only when
///       the signer is the pin, the embedded blob hashes to its
///       build-time digest, and the evidence names the commit this
///       build was cut from (`unknown` — no VCS answer at all — rides
///       on the evidence alone, and the sentence says so).
///   `refused:<shape>` — the evidence lane refused by name:
///       `stale:<commit>` (the evidence names another commit than the
///       unsigned HEAD), `contradiction` (the evidence claims HEAD
///       while HEAD's object carries no signature — a forged file),
///       `bad-evidence` (the evidence did not verify against the
///       pinned key), `tree-modified:<digest>` / `tree-unreadable`
///       (the working tree no longer hashes to the signed tree).
#[must_use]
pub(crate) fn commit_signature_verdict(stamp: &str, commit_sha: &str) -> (bool, String) {
    let (state, evidence) = split_stamp(stamp);
    match state {
        "verified" => {
            let fpr = evidence.unwrap_or_default();
            if fpr == PINNED_MAINTAINER_KEY_FPR {
                (
                    true,
                    format!(
                        "commit {commit_sha} carries a GPG signature by the pinned \
                         maintainer key {} (verified against the repo's pinned public \
                         key at build time)",
                        short_fpr(fpr)
                    ),
                )
            } else {
                // A VALIDSIG that is not the pin: the signature is
                // real but the signer is not the maintainer — the
                // MITM shape, named by fingerprint.
                (
                    false,
                    format!(
                        "commit {commit_sha} is signed by {} — NOT the pinned \
                         maintainer key {}",
                        short_fpr(fpr),
                        short_fpr(PINNED_MAINTAINER_KEY_FPR)
                    ),
                )
            }
        }
        "verified-evidence" => verified_evidence(evidence.unwrap_or_default(), commit_sha),
        "refused" => (
            false,
            refused_detail(evidence.unwrap_or_default(), commit_sha),
        ),
        "wrong-key" => (
            false,
            format!(
                "commit {commit_sha} carries a valid GPG signature by {} — NOT the \
                 pinned maintainer key {}",
                short_fpr(evidence.unwrap_or("an unknown key")),
                short_fpr(PINNED_MAINTAINER_KEY_FPR)
            ),
        ),
        "no-key" => (
            false,
            format!(
                "commit {commit_sha} carries a signature the pinned maintainer key \
                 does not cover{} — not the maintainer's signature",
                evidence
                    .map(|fpr| format!(" (signed by {fpr})"))
                    .unwrap_or_default()
            ),
        ),
        "bad-signature" => (
            false,
            format!(
                "commit {commit_sha} carries a GPG signature that FAILED the \
                 cryptographic check"
            ),
        ),
        "unsigned" => (
            false,
            format!(
                "commit {commit_sha} carries NO GPG signature — the provenance \
                 chain stops at an unbound commit; bind releases to signed \
                 commits/tags"
            ),
        ),
        "no-vcs" => (
            false,
            "no-vcs — built from a source snapshot without VCS evidence or \
             commit-sig evidence; the commit signature cannot be verified here"
                .to_string(),
        ),
        "unavailable" => (
            false,
            "signature evidence exists but the build machine could not verify \
             (git/gpg unavailable at build time)"
                .to_string(),
        ),
        // "unstamped" and anything a future stamp grammar emits but
        // this binary does not know: fail closed, never a silent
        // pass (the D4 missing-stamp law).
        other => (
            false,
            format!("no commit-signature verdict ({other}) — fail-closed"),
        ),
    }
}

/// The evidence lane: the build had no VCS checkout and verified the
/// embedded evidence file instead (build/evidence.rs). Three checks,
/// every one named on refusal.
fn verified_evidence(fpr: &str, commit_sha: &str) -> (bool, String) {
    if fpr != PINNED_MAINTAINER_KEY_FPR {
        return (
            false,
            format!(
                "the embedded evidence names signer {} — NOT the pinned maintainer key {}",
                short_fpr(fpr),
                short_fpr(PINNED_MAINTAINER_KEY_FPR)
            ),
        );
    }
    if !crate::info::commit_evidence_intact() {
        return (
            false,
            "the embedded evidence blob does not hash to its build-time digest — the \
             bytes were patched after the build"
                .to_string(),
        );
    }
    let named = crate::info::commit_evidence_commit().unwrap_or("an unparseable commit");
    if !evidence_names_this_build(named, commit_sha) {
        return (
            false,
            format!(
                "the embedded evidence names commit {named} but this build was cut \
                 from {commit_sha} — the binary is not the one the evidence vouches for"
            ),
        );
    }
    (
        true,
        format!(
            "commit {} carries a GPG signature by the pinned maintainer key {} (verified \
             at build time against the repo's pinned public key, from the embedded \
             evidence — the build carried no VCS checkout; the binding is \
             evidence-level, docs/PROVENANCE.md)",
            short_commit(named),
            short_fpr(PINNED_MAINTAINER_KEY_FPR)
        ),
    )
}

/// Does the evidence name the commit this build was cut from? A
/// build with no VCS answer at all (`unknown`) rides on the evidence
/// alone — it has nothing to contradict it, and the D5 sentence says
/// so; a build that DOES know its commit must be named by the
/// evidence (the registry lane: `.cargo_vcs_info.json`'s sha).
fn evidence_names_this_build(named: &str, commit_sha: &str) -> bool {
    commit_sha == "unknown" || named.starts_with(commit_sha)
}

/// The refused shapes, each one named (build/gpg.rs's evidence-lane
/// refusals; the wording is the contract docs/PROVENANCE.md records).
fn refused_detail(shape: &str, commit_sha: &str) -> String {
    match shape {
        "contradiction" => format!(
            "the embedded evidence claims commit {commit_sha} is signed, but HEAD's \
             commit object carries no gpgsig header — a forged evidence file"
        ),
        "bad-evidence" => "the embedded evidence did not verify against the pinned key \
                           at build time (malformed, a foreign signer, or a failed \
                           signature check)"
            .to_string(),
        "tree-unreadable" => "the working tree could not be hashed at build time (git or \
                              a tracked file unreadable) — the signed source tree cannot \
                              be matched"
            .to_string(),
        other => match other.split_once(':') {
            Some(("stale", named)) => format!(
                "stale evidence: evidence.commit != HEAD.commit — the embedded evidence \
                 names commit {named} but HEAD is {commit_sha} (unsigned); D5 refuses \
                 until the release commit is signed and stamped \
                 (scripts/dev/stamp-release.sh)"
            ),
            Some(("tree-modified", digest)) => format!(
                "the working tree hashes to b3:{digest} but the signed source tree is \
                 different — the source moved after the signing; this binary would not \
                 be the signed source"
            ),
            _ => format!("refused ({other}) — fail-closed"),
        },
    }
}

/// The canonical `commit-sig=` token for the `-V` Depth-matrix line
/// (night-critical-estate): exactly one of `verified:<keyid>`,
/// `unsigned`, `no-vcs`, or `refused` — a script gating on the line
/// never meets a fifth word, and `verified:` is printed ONLY when
/// the signer is the pinned key and (on the evidence lane) the
/// embedded blob is intact and names this build.
#[must_use]
pub(crate) fn commit_sig_token(stamp: &str) -> String {
    let (state, evidence) = split_stamp(stamp);
    let pinned = evidence == Some(PINNED_MAINTAINER_KEY_FPR);
    match state {
        "verified" if pinned => verified_token(),
        "verified-evidence"
            if pinned
                && crate::info::commit_evidence_intact()
                && evidence_names_this_build(
                    crate::info::commit_evidence_commit().unwrap_or_default(),
                    crate::info::build_hash(),
                ) =>
        {
            verified_token()
        }
        "unsigned" => "unsigned".to_string(),
        "no-vcs" => "no-vcs".to_string(),
        _ => "refused".to_string(),
    }
}

/// `verified:<long key id>` — the pin's last 16 hex, the id the
/// docs publish.
fn verified_token() -> String {
    format!("verified:{}", short_fpr(PINNED_MAINTAINER_KEY_FPR))
}

/// The "unbound HEAD" class (the sig ladder's `Unsigned` verdict):
/// the commit the build was cut from carries no signature — the bare
/// `unsigned` stamp, or the `refused:stale:<commit>` shape (an
/// unsigned HEAD beside an evidence file naming an earlier signed
/// commit: the normal state of a development tree between releases,
/// where the evidence is stale and HEAD is simply unsigned). Every
/// other refusal — a forged evidence file, a foreign signer, no VCS
/// and no evidence at all — is NOT this class.
#[must_use]
pub(crate) fn commit_signature_is_unbound_class(stamp: &str) -> bool {
    let (state, evidence) = split_stamp(stamp);
    state == "unsigned" || (state == "refused" && evidence.is_some_and(|e| e.starts_with("stale:")))
}

/// The stamp grammar `<state>[:<evidence>]`, split once.
fn split_stamp(stamp: &str) -> (&str, Option<&str>) {
    match stamp.split_once(':') {
        Some((state, evidence)) => (state, Some(evidence)),
        None => (stamp, None),
    }
}

/// The display shape for commit ids: 7-hex short when the input
/// carries that much, else the input as-is.
fn short_commit(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

/// The display shape for fingerprints: 16-hex long id when the input
/// carries at least that much, else the input as-is (an honest
/// shorter token beats a truncated lie).
fn short_fpr(fpr: &str) -> String {
    if fpr.len() >= 16 {
        fpr[fpr.len() - 16..].to_string()
    } else {
        fpr.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED: &str = PINNED_MAINTAINER_KEY_FPR;

    /// The pin itself is load-bearing: a 40-hex fingerprint, and the
    /// long id's tail matches the key asset the docs name.
    #[test]
    fn the_pinned_fingerprint_is_the_documented_shape() {
        assert_eq!(PINNED.len(), 40, "a full OpenPGP fingerprint is 40 hex");
        assert!(
            PINNED.bytes().all(|b| b.is_ascii_hexdigit()),
            "hex only: {PINNED}"
        );
        assert!(
            PINNED.ends_with("9877FF11433117A3"),
            "the long id docs/VERIFY_RELEASE.md publishes: {PINNED}"
        );
    }

    #[test]
    fn verified_by_the_pinned_key_passes_naming_the_key() {
        let (passed, detail) = commit_signature_verdict(&format!("verified:{PINNED}"), "089badd");
        assert!(passed, "{detail}");
        assert!(
            detail.contains("089badd") && detail.contains("9877FF11433117A3"),
            "names the commit and the key: {detail}"
        );
    }

    /// The signing-subkey world: gpg's VALIDSIG reports the SUBKEY
    /// when a subkey signed; build.rs already resolves to the
    /// primary before stamping, so a stamped fpr that is not the
    /// pinned primary is a foreign signer — even a well-formed one.
    #[test]
    fn verified_by_a_foreign_fingerprint_fails_by_name() {
        let foreign = "A".repeat(39) + "2";
        let (passed, detail) = commit_signature_verdict(&format!("verified:{foreign}"), "089badd");
        assert!(!passed, "a foreign signer must fail: {detail}");
        assert!(
            detail.contains("NOT the pinned maintainer key"),
            "names the tamper shape: {detail}"
        );
    }

    #[test]
    fn wrong_key_fails_naming_both_keys() {
        let (passed, detail) = commit_signature_verdict(
            "wrong-key:0123456789abcdef0123456789abcdef01234567",
            "ab12cd3",
        );
        assert!(!passed);
        assert!(
            detail.contains("89abcdef01234567"),
            "the foreign key: {detail}"
        );
        assert!(detail.contains("9877FF11433117A3"), "the pin: {detail}");
    }

    #[test]
    fn no_key_with_evidence_names_the_foreign_signer() {
        let (passed, detail) =
            commit_signature_verdict("no-key:0123456789abcdef0123456789abcdef01234567", "ab12cd3");
        assert!(!passed);
        assert!(detail.contains("signed by 0123456789abcdef0123456789abcdef01234567"));
        // The bare state (ERRSIG carried no full fpr) still fails.
        let (passed, _) = commit_signature_verdict("no-key", "ab12cd3");
        assert!(!passed);
    }

    #[test]
    fn unsigned_fails_as_the_incomplete_chain() {
        let (passed, detail) = commit_signature_verdict("unsigned", "ab12cd3");
        assert!(!passed);
        assert!(
            detail.contains("NO GPG signature") && detail.contains("ab12cd3"),
            "the row states the gap: {detail}"
        );
    }

    #[test]
    fn degraded_states_fail_their_honest_sentences() {
        for stamp in ["bad-signature", "no-vcs", "unavailable", "unstamped", ""] {
            let (passed, detail) = commit_signature_verdict(stamp, "ab12cd3");
            assert!(!passed, "{stamp} must fail");
            assert!(!detail.is_empty(), "{stamp} must say why");
        }
    }

    /// night-critical-estate, the registry lane: the evidence verified
    /// at build time by the pinned key passes when the build has no
    /// VCS answer to contradict it (`unknown` — a source export),
    /// naming the key and the evidence-level binding. The test build
    /// embeds the tree's evidence file intact, so the integrity check
    /// is the real one, not a mocked one.
    #[test]
    fn verified_evidence_passes_on_the_pinned_key_without_a_vcs_answer() {
        let (passed, detail) =
            commit_signature_verdict(&format!("verified-evidence:{PINNED}"), "unknown");
        assert!(passed, "{detail}");
        assert!(
            detail.contains("9877FF11433117A3"),
            "names the key: {detail}"
        );
        assert!(
            detail.contains("evidence-level"),
            "states the binding's level: {detail}"
        );
        // The sentence carries the 7-hex short form (the report's
        // own commit shape); the full id rides the evidence line.
        let short = &crate::info::commit_evidence_commit().unwrap_or("??")[..7];
        assert!(
            detail.contains(short),
            "names the evidence's commit: {detail}"
        );
    }

    /// A build that DOES know its commit must be named by the
    /// evidence: a registry tarball whose `.cargo_vcs_info.json` sha
    /// differs from the evidence's commit is not the binary the
    /// evidence vouches for — refused, both commits named.
    #[test]
    fn verified_evidence_refuses_when_the_build_names_another_commit() {
        let (passed, detail) =
            commit_signature_verdict(&format!("verified-evidence:{PINNED}"), "ab12cd3");
        assert!(
            !passed,
            "a contradicting build commit must refuse: {detail}"
        );
        assert!(
            detail.contains("ab12cd3"),
            "names the build's commit: {detail}"
        );
        assert!(
            detail.contains("names commit"),
            "names the evidence's commit: {detail}"
        );
    }

    #[test]
    fn verified_evidence_by_a_foreign_fingerprint_refuses() {
        let foreign = "A".repeat(39) + "2";
        let (passed, detail) =
            commit_signature_verdict(&format!("verified-evidence:{foreign}"), "unknown");
        assert!(!passed, "{detail}");
        assert!(detail.contains("NOT the pinned maintainer key"), "{detail}");
    }

    /// Every refused shape answers with its own sentence — the stale
    /// shape carries the task's contract wording verbatim, the
    /// tree-modified shape carries the drifted digest.
    #[test]
    fn refused_shapes_name_their_shape() {
        let (passed, stale) = commit_signature_verdict(
            "refused:stale:a0885bda0a3fa52224d9c8c85c45460af073bf50",
            "ab12cd3",
        );
        assert!(!passed);
        assert!(
            stale.contains("stale evidence: evidence.commit != HEAD.commit"),
            "{stale}"
        );
        assert!(
            stale.contains("a0885bd") && stale.contains("ab12cd3"),
            "{stale}"
        );
        let (_, contradiction) = commit_signature_verdict("refused:contradiction", "ab12cd3");
        assert!(
            contradiction.contains("forged evidence file"),
            "{contradiction}"
        );
        let (_, bad) = commit_signature_verdict("refused:bad-evidence", "ab12cd3");
        assert!(bad.contains("did not verify"), "{bad}");
        let digest = "b".repeat(64);
        let (_, moved) =
            commit_signature_verdict(&format!("refused:tree-modified:{digest}"), "ab12cd3");
        assert!(
            moved.contains(&digest) && moved.contains("signed source tree"),
            "{moved}"
        );
        let (_, unreadable) = commit_signature_verdict("refused:tree-unreadable", "ab12cd3");
        assert!(unreadable.contains("could not be hashed"), "{unreadable}");
        let (passed, unknown) = commit_signature_verdict("refused:some-future-shape", "ab12cd3");
        assert!(!passed && unknown.contains("fail-closed"), "{unknown}");
    }

    /// The canonical `-V` token set: exactly `verified:<keyid>`,
    /// `unsigned`, `no-vcs`, or `refused` — and `verified:` only
    /// behind the pin (plus, on the evidence lane, the intact blob
    /// naming this build, which the test environment may or may not
    /// satisfy; either answer is one of the two honest ones).
    #[test]
    fn commit_sig_token_is_the_canonical_set() {
        assert_eq!(
            commit_sig_token(&format!("verified:{PINNED}")),
            "verified:9877FF11433117A3"
        );
        assert_eq!(commit_sig_token("unsigned"), "unsigned");
        assert_eq!(commit_sig_token("no-vcs"), "no-vcs");
        for refused in [
            "verified:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "wrong-key:0123456789abcdef0123456789abcdef01234567",
            "no-key",
            "bad-signature",
            "unavailable",
            "unstamped",
            "",
            "refused:stale:a0885bda0a3fa52224d9c8c85c45460af073bf50",
            "refused:contradiction",
            "refused:bad-evidence",
        ] {
            assert_eq!(commit_sig_token(refused), "refused", "{refused}");
        }
        assert!(commit_signature_is_unbound_class("unsigned"));
        assert!(commit_signature_is_unbound_class("refused:stale:a0885bd"));
        for bound in [
            "refused:contradiction",
            "refused:bad-evidence",
            "no-vcs",
            "bad-signature",
            "",
        ] {
            assert!(
                !commit_signature_is_unbound_class(bound),
                "{bound} is not the unbound-HEAD class"
            );
        }
        let evidence_lane = commit_sig_token(&format!("verified-evidence:{PINNED}"));
        assert!(
            evidence_lane == "verified:9877FF11433117A3" || evidence_lane == "refused",
            "{evidence_lane}"
        );
        assert_eq!(
            commit_sig_token("verified-evidence:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "refused"
        );
    }
}

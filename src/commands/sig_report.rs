// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The `sig` command surface — the six-depth signature report
//! (night-signature-advanced-1; D4 added by night-depth-hardening-Z2,
//! D5 by night-solid-defense-2).
//!
//! The owner runs sibling tools across the fleet (zejtron and
//! cosmostrix print the same depth-ladder shape), so `zyntralium sig`
//! renders the same verdict ladder over zyntralium's own provenance
//! layers. The ladder itself — the six rows, the pass count, the
//! verdict class — is evaluated ONCE in src/info/sig_ladder.rs and
//! shared with the `-V` report's `depth-verdict=` field
//! (night-critical-estate: the two surfaces can no longer disagree
//! about what "verified" means); this module renders it:
//!
//!   D0  runtime-identity — the lane-honest masked manifest
//!       materializes and carries the marker and the identity shape.
//!   D1  embedded-marker — the masked authors layer materializes and
//!       binds to the manifest identity (coherent pair).
//!   D2  anchor-integrity — the embedded blake3 anchor recomputes from
//!       the materialized payload (the cryptographic seal).
//!   D3  binary-self-hash — blake3 over the running executable image.
//!   D4  object-integrity — blake3 over each embedded eBPF object,
//!       compared against the digest build.rs stamped into the binary
//!       at build time (night-depth-hardening-Z2), then the proof
//!       pack against the build's seal and the certified pin
//!       (night-frontier-Z21, night-critical-estate). The binary
//!       proves the kernel programs it carries are the ones its build
//!       pinned — an object patched inside the artifact fails by
//!       name. This is the camera's own seal: D0-D2 prove the
//!       ownership claim, D3 the whole image, D4 the ring-0 payload
//!       specifically — the most sensitive asset in the binary.
//!   D5  commit-signature — the commit the binary claims is GPG-
//!       signed by the PINNED maintainer key, verified at build time
//!       against the repo's own pinned public key in an isolated
//!       keyring (night-solid-defense-2) — or, when the build had no
//!       VCS checkout, the embedded commit-sig evidence verified the
//!       same way (night-critical-estate). This is the row that binds
//!       the provenance claim to the release channel: with the
//!       maintainer key verified out-of-band and releases cut from
//!       signed tags, D5 closes the key → tag → commit → binary chain.
//!
//! # Row words (night-critical-estate)
//!
//! `pass` when a depth verified. `FAIL` for the integrity depths'
//! tamper class (a patched object, a drifted pack, a broken anchor).
//! `refused` for every non-pass state of the commit-signature depth:
//! an unsigned commit, a foreign key, a stale or forged evidence
//! file, a build with no VCS — the depth did not verify and the
//! report says so in the word the contract names.
//!
//! Numbering note (the cosmostrix contract, kept verbatim): the
//! D0-D3 depth rows are the VERIFICATION depths the sibling tools
//! share; D4 is zyntralium's own fifth row (the eBPF estate has no
//! sibling counterpart to verify) and D5 its sixth (the commit
//! binding, the supply-chain layer no sibling carries yet). The
//! `-V` Depth-matrix line's d0:-d3: tokens are the four STORAGE
//! layers (masked manifests, masked authors, FNV fingerprints,
//! blake3 anchor) — a different axis; the `-V` line carries the
//! ladder's COUNT (`depth-verdict=N/6`) and the D5 state token
//! (`commit-sig=`), while the per-row sentences ride this report
//! alone. The two numbering systems are documented here so a reader
//! never has to guess which axis a `D2` refers to.
//!
//! The first three depths are the `-V` Depth-matrix line rendered per
//! depth; they reuse [`provenance_view`]'s single pass (the invariant
//! documented in `src/info/signature.rs` — the report shows exactly
//! the bytes the integrity folds verify). D3, D4 and D5 are exclusive
//! to this command's DETAIL: D3 reads the whole image, D4 hashes the
//! embedded kernel objects, D5 reports the build-time commit-signature
//! verdict.
//!
//! # Honest limits of D3
//!
//! A self-hash cannot embed its own digest (the chicken-and-egg law of
//! hashing), so D3 is a FINGERPRINT, not a self-verifying seal: it is
//! the value to compare against a published release hash (or a
//! previously recorded local hash) to prove the exact image running.
//! `pass` means the image was read in full and hashed; the comparison
//! is the caller's. The docs and the report text below say this
//! plainly — no fake "verified against itself" claim anywhere.
//!
//! # Exit contract
//!
//! The report exits 1 on any non-Authentic verdict
//! ([`SigVerdict::Tampered`] and [`SigVerdict::Unsigned`] — the
//! any-failed-depth contract names the exit, not the verdict class) —
//! this tree's runtime-fatal code (clap usage errors exit 2, runtime
//! failures exit 1; the sibling tools gate on their own code under the
//! same law) — so a script can gate on the verdict without parsing
//! the text. The report itself stays side-effect free; the dispatcher
//! flushes before the hard exit because the verdict IS the error
//! surface and a swallowed buffer would hide it.

// The provenance lane's surface functions ride info's pub(crate)
// re-exports (the modules themselves stay private to info — one
// import point per the tree's visibility discipline).
use crate::info::{
    build_hash, build_time, commit_evidence_b3, commit_evidence_commit, commit_evidence_intact,
    commit_evidence_present, commit_evidence_signer_keyid, commit_evidence_source_tree_b3,
    commit_evidence_timestamp, identity_of, manifest_fingerprint, provenance_view,
};
use crate::output::brand_bold;

pub(crate) use crate::info::sig_ladder::{SigVerdict, evaluate};
// The ladder's readers the report's own tests exercise (the test
// module rides `use super::*`; the definitions have one home). The
// bin build never calls them directly, so the re-exports are
// test-gated — the -D warnings law.
#[cfg(test)]
pub(crate) use crate::info::sig_ladder::binary_self_hash;
#[cfg(all(test, feature = "ebpf"))]
pub(crate) use crate::info::sig_ladder::object_matches_digest;

/// Run the six-depth ladder and render the full report block.
///
/// The banner is the one colored line — brand purple, bold, the
/// doctor/update banner tier (the owner's purple mark: the signature
/// IS the brand mark, NIGHT-hunt-5's engraving law) — and the depth
/// rows stay plain so the text greps cleanly
/// (`zyntralium sig | grep "D5 commit-signature"`). The text is stable by
/// contract (tests pin its shape, like the `-V` report): boxed header,
/// six depth rows, an identity field block, then the verdict.
/// Computing the verdict is separated from printing so tests can hold
/// the text without capturing stdout.
#[must_use]
pub(crate) fn sig_report() -> (String, SigVerdict) {
    let view = provenance_view();
    let ladder = evaluate(&view);
    let identity = identity_of(&view.manifest);

    let mut text = String::new();
    text.push_str(&brand_bold("━━━ zyntralium signature — depth matrix ━━━"));
    text.push('\n');
    for (i, row) in ladder.rows.iter().enumerate() {
        // The row word: the commit-signature depth refuses, the
        // integrity depths FAIL (the contract docs/PROVENANCE.md
        // records — a reader never has to infer which class a
        // non-pass row is from its sentence).
        let status = match (row.passed, row.name) {
            (true, _) => "pass",
            (false, "commit-signature") => "refused",
            (false, _) => "FAIL",
        };
        text.push_str(&format!(
            "D{} {:<18} {} — {}\n",
            i, row.name, status, row.detail
        ));
    }
    text.push('\n');
    text.push_str(&format!("identity    {identity}\n"));
    // night-ux-orion-2: the contact row rides the materialized authors
    // layer's own email segment (the D1 claim's angle-bracket tail) -
    // one plaintext source, zero new constants.
    if let Some((_, email)) = view.authors.rsplit_once('<') {
        let email = email.trim_end_matches('>');
        text.push_str(&format!("contact     {email}\n"));
    }
    text.push_str(&format!(
        "fingerprint fp={:016x} (fnv1a64, dual-layer)\n",
        manifest_fingerprint()
    ));
    text.push_str(&format!("anchor      b3:{}\n", view.anchor_hex));
    text.push_str(&format!("commit      {}\n", build_hash()));
    text.push_str(&format!("build-time  {}\n", build_time()));
    // night-critical-estate: the commit-sig evidence the binary
    // carries — the blob's digest (the value an out-of-band consumer
    // compares against `b3sum assets/gpg/commit-sig.evidence` in the
    // signed source tree) and the stamped fields a consumer checks
    // against the signed commit: which commit, which signer, which
    // source tree, signed when. None rode the build: said so, never
    // omitted.
    if commit_evidence_present() {
        let state = if commit_evidence_intact() {
            "intact"
        } else {
            "PATCHED — does not hash to its build-time digest"
        };
        text.push_str(&format!(
            "evidence    b3:{} commit {} signer {} tree b3:{} signed {} ({state})\n",
            commit_evidence_b3(),
            commit_evidence_commit().unwrap_or("unparseable"),
            commit_evidence_signer_keyid().unwrap_or("unknown"),
            commit_evidence_source_tree_b3().unwrap_or("unknown"),
            commit_evidence_timestamp().unwrap_or("unknown"),
        ));
    } else {
        text.push_str("evidence    none — no commit-sig evidence rode this build\n");
    }
    // night-critical-estate: no attestation ledger exists in this
    // tree (no sigstore/DSSE records, no countersigned log) — the
    // row says so instead of implying one.
    text.push_str("attest-log  N/A — stateless ledger\n");
    text.push('\n');
    let depths_passed = ladder.depths_passed();
    text.push_str(&format!(
        "verdict: SIGNATURE: {} ({depths_passed}/{} depths verified)\n",
        match ladder.verdict {
            SigVerdict::Authentic => "AUTHENTIC",
            SigVerdict::Unsigned => "UNSIGNED",
            SigVerdict::Tampered => "TAMPERED",
        },
        ladder.rows.len()
    ));
    // night-dragon-fly-4: the unsigned class carries its own note —
    // the verdict names the missing link honestly, and the self-hash
    // note below stays the closing line for every verdict.
    if ladder.verdict == SigVerdict::Unsigned {
        text.push_str(
            "note: an unsigned commit is a missing provenance link, not a\n\
             modification — every integrity depth above verifies; releases\n\
             still bind to signed commits/tags.\n",
        );
    }
    text.push_str("note: the self-hash is a fingerprint to compare against a\n");
    // night-depth-infra-1: no trailing newline here — println_safe!
    // writes the terminal one itself, and the doubled byte this line
    // used to carry was the census's only output-hygiene catch.
    text.push_str("published release hash; it cannot embed its own digest.");

    (text, ladder.verdict)
}

/// Print the report (the `sig` dispatch calls this, then exits 1 on
/// tamper so scripts can gate on the exit code).
pub(crate) fn run() {
    let (text, verdict) = sig_report();
    println_safe!("{text}");
    if verdict != SigVerdict::Authentic {
        // Flush the report before the hard exit: the verdict IS the
        // error surface, and a swallowed buffer would hide it.
        use std::io::Write;
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
}

#[cfg(test)]
#[path = "../../test/info/sig_report_tests.rs"]
mod sig_report_tests;

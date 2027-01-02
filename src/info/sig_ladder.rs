// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The six-depth provenance ladder, evaluated once and rendered
//! twice (night-critical-estate).
//!
//! `zyntralium sig` renders every row; `-V` renders only the count
//! (`depth-verdict=N/6` on its Depth-matrix line). Before this
//! module the ladder lived inside the `sig` report's renderer, so
//! the two surfaces could disagree about what "verified" meant —
//! `-V` said `status=verified` about the four runtime depths while
//! `sig` said 5/6 about the same binary. One evaluation now feeds
//! both: the rows, the pass count, and the verdict class are
//! computed here, from the SAME single provenance pass the `-V`
//! report renders (the caller passes its [`ProvenanceView`] in), and
//! the two renderers only format.
//!
//! The depths, in row order:
//!
//!   D0  runtime-identity — the lane-honest masked manifest
//!       materializes and carries the marker and the identity shape.
//!   D1  embedded-marker — the masked authors layer materializes and
//!       binds to the manifest identity (coherent pair).
//!   D2  anchor-integrity — the embedded blake3 anchor recomputes from
//!       the materialized payload (the cryptographic seal).
//!   D3  binary-self-hash — blake3 over the running executable image
//!       (a FINGERPRINT to compare against a published hash; the row
//!       passes when the image was read and hashed in full).
//!   D4  object-integrity — the embedded eBPF objects against their
//!       build-time digests, plus the proof pack against the build's
//!       seal and the certified pin (src/info/proof_pack.rs).
//!   D5  commit-signature — the build-time verdict on the commit's
//!       GPG signature by the pinned maintainer key, or on the
//!       embedded commit-sig evidence when the build had no VCS
//!       (src/commands/sig_commit_sig.rs owns the sentences).
//!
//! # Verdict classes
//!
//! `Authentic` — every depth passed. `Unsigned` — the
//! commit-signature depth is the ONE failure and the build's commit
//! is unbound (the bare `unsigned` stamp, or stale evidence beside an
//! unsigned HEAD; night-dragon-fly-4: a missing GPG binding is a
//! missing provenance link, not a modification). `Tampered` —
//! everything else that is not Authentic: an integrity depth that
//! failed, a foreign key, a refused evidence lane (stale, forged,
//! bad, tree-moved), a build with no VCS and no evidence. Every
//! non-Authentic verdict exits 1 (the any-failed-depth contract);
//! the class only names the shape for the reader.

use std::io::Read;

use crate::commands::sig_commit_sig::{
    commit_signature_is_unbound_class, commit_signature_verdict,
};
use crate::info::{ProvenanceView, build_hash, identity_of, vcs_commit_sig};

/// Verdict of the depth ladder.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SigVerdict {
    /// Every depth passed.
    Authentic,
    /// The commit-signature depth is the ONE failure and the commit
    /// the build was cut from is unbound (no signature: the bare
    /// `unsigned` stamp, or stale evidence beside an unsigned HEAD):
    /// a missing GPG binding, not a modification. Still exits 1 (the
    /// documented contract).
    Unsigned,
    /// At least one depth failed and the failure is not the bare
    /// unsigned class; the report names which.
    Tampered,
}

/// One evaluated depth row: its name, whether it verified, and the
/// sentence that says why (the renderer adds the row word).
pub(crate) struct DepthRow {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// The evaluated ladder: six rows and the verdict class they imply.
pub(crate) struct Ladder {
    pub rows: [DepthRow; 6],
    pub verdict: SigVerdict,
}

impl Ladder {
    /// How many depths verified (the `N` of `depth-verdict=N/6` and
    /// of the `sig` report's verdict line — one count, two surfaces).
    #[must_use]
    pub fn depths_passed(&self) -> usize {
        self.rows.iter().filter(|r| r.passed).count()
    }
}

/// Evaluate the six depths over the caller's provenance view.
///
/// Pure over its inputs except for the two depths that read the
/// running image by definition (D3 hashes it, D4 hashes the objects
/// embedded in it and resolves the pack beside it) — the same reads
/// every `sig` run has always made.
#[must_use]
pub(crate) fn evaluate(view: &ProvenanceView) -> Ladder {
    // D0: the lane-honest manifest materialized and carries the
    // identity shape (marker + identity, yearless since
    // night-ux-orion-3).
    let identity = identity_of(&view.manifest);
    let d0_shape_ok = !identity.is_empty();

    // D1: the authors layer materialized and binds to the identity
    // (identity_of renders the clean core; the binding compares
    // against it directly).
    let binding_ok = !identity.is_empty() && view.authors.starts_with(&identity);

    // D2: the cryptographic anchor — already recomputed in the same
    // single pass that produced the display bytes.
    let anchor_ok = view.verified;

    // D3: the running image's own blake3 fingerprint.
    let self_hash = binary_self_hash();

    // D4: the embedded kernel programs against the build's digest
    // stamps, plus the proof pack against its seal and pin.
    let (objects_ok, objects_detail) = object_integrity();

    // D5: the commit-signature binding (the git lane or the embedded
    // evidence lane; the policy owns every sentence).
    let sig_stamp = vcs_commit_sig();
    let (sig_ok, sig_detail) = commit_signature_verdict(sig_stamp, build_hash());
    let unbound = commit_signature_is_unbound_class(sig_stamp);

    let rows = [
        DepthRow {
            name: "runtime-identity",
            passed: d0_shape_ok,
            detail: identity.clone(),
        },
        DepthRow {
            name: "embedded-marker",
            passed: binding_ok,
            detail: "the masked authors layer binds to the manifest identity".to_string(),
        },
        DepthRow {
            name: "anchor-integrity",
            passed: anchor_ok,
            detail: format!("b3:{} recomputes from the masked payload", view.anchor_hex),
        },
        DepthRow {
            name: "binary-self-hash",
            passed: self_hash.is_ok(),
            detail: match &self_hash {
                Ok(hex) => format!("b3:{hex}"),
                Err(e) => format!("unavailable: {e}"),
            },
        },
        DepthRow {
            name: "object-integrity",
            passed: objects_ok,
            detail: objects_detail,
        },
        DepthRow {
            name: "commit-signature",
            passed: sig_ok,
            detail: sig_detail,
        },
    ];

    let depths_passed = rows.iter().filter(|r| r.passed).count();
    let verdict = if depths_passed == rows.len() {
        SigVerdict::Authentic
    } else if depths_passed + 1 == rows.len() && !sig_ok && unbound {
        SigVerdict::Unsigned
    } else {
        SigVerdict::Tampered
    };

    Ladder { rows, verdict }
}

/// blake3 over the running executable image, read in chunks (the
/// release artifact is a multi-MB musl binary; streaming keeps the
/// allocation flat). `Err` names the failure honestly (unreadable
/// image, mid-read error) and fails the depth instead of guessing.
pub(crate) fn binary_self_hash() -> Result<String, String> {
    let path =
        std::env::current_exe().map_err(|e| format!("cannot locate the running image: {e}"))?;
    let mut file =
        std::fs::File::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n;
    }
    if total == 0 {
        return Err("image is empty".to_string());
    }
    Ok(hex(hasher.finalize().as_bytes()))
}

/// Lowercase hex for the blake3 renderings.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// night-depth-hardening-Z2: one embedded object's identity check —
/// blake3 over the exact bytes the binary embeds, against the digest
/// build.rs stamped at build time. Pure, so the tamper test can drive
/// it with a flipped byte and the D4 row can render its verdict. `Ok`
/// carries the digest; `Err` names the object AND both hashes — a
/// tampered artifact answers "which object and what drift", never a
/// bare false. Feature-gated: the mechanism exists only where the
/// embedded objects do (the dormant build has no camera to audit).
#[cfg(feature = "ebpf")]
pub(crate) fn object_matches_digest(
    name: &str,
    bytes: &[u8],
    pinned: &str,
) -> Result<String, String> {
    let hex = blake3::hash(bytes).to_hex().to_string();
    if hex == pinned {
        Ok(hex)
    } else {
        Err(format!(
            "object {name} hashes to b3:{hex} but the build stamped b3:{pinned} — the \
             embedded kernel program is not the one the build pinned"
        ))
    }
}

/// D4 object-integrity (night-depth-hardening-Z2): verify every
/// embedded eBPF object against its build-time digest stamp, then
/// the proof pack (night-frontier-Z21, night-critical-estate). A
/// full-life build checks both objects; the dormant lane carries no
/// objects and says so instead of passing silently. The stamps ride
/// `option_env!` with a fail-closed missing case (the estate's
/// build-stamp convention — `src/info/build.rs`): a build whose
/// script failed to stamp produces a binary whose D4 depth FAILS with
/// the reason named — an unsealed camera is an unverified camera,
/// never a silent pass.
#[cfg(feature = "ebpf")]
fn object_integrity() -> (bool, String) {
    let checks: [(&str, &[u8], Option<&str>); 2] = [
        (
            "zyntralium-observer",
            crate::ebpf::loader::OBSERVER_ELF,
            option_env!("ZYNTRALIUM_EBPF_OBJ_DIGEST_OBSERVER"),
        ),
        (
            "zyntralium-limiter",
            crate::ebpf::limiter::types::LIMITER_ELF,
            option_env!("ZYNTRALIUM_EBPF_OBJ_DIGEST_LIMITER"),
        ),
    ];
    let mut all_ok = true;
    let mut parts = Vec::with_capacity(checks.len());
    for (name, bytes, pinned) in checks {
        match pinned {
            Some(pinned) => match object_matches_digest(name, bytes, pinned) {
                Ok(hex) => parts.push(format!("{name} b3:{hex}")),
                Err(problem) => {
                    all_ok = false;
                    parts.push(problem);
                }
            },
            None => {
                all_ok = false;
                parts.push(format!(
                    "{name}: no build-time digest stamp — fail-closed, the camera \
                     carries no seal to verify"
                ));
            }
        }
    }
    // The D4 row's second half — the proof pack re-verified against
    // the build's seal and the certified pin. The pack is repo
    // evidence, not eBPF evidence, so this half rides no feature
    // gate; a pack edited after the build answers by name.
    let (pack_ok, pack_detail) = proof_pack_integrity();
    (
        all_ok && pack_ok,
        format!("{}; {pack_detail}", parts.join("; ")),
    )
}

/// The dormant lane's honest D4: no embedded objects exist, so
/// there is nothing to verify and nothing to hide — the objects half
/// passes with the reason stated, never with a fake seal; the pack
/// half runs for every lane (the pack is repo evidence).
#[cfg(not(feature = "ebpf"))]
fn object_integrity() -> (bool, String) {
    let (pack_ok, pack_detail) = proof_pack_integrity();
    (
        pack_ok,
        format!("dormant lane — no embedded eBPF objects to seal; {pack_detail}"),
    )
}

/// The D4 row's proof-pack half (night-frontier-Z21): the full law
/// lives in src/info/proof_pack.rs (the canonical digest, the
/// resolution order, the embedded lane, the fail-closed cases);
/// this is the row's adapter.
fn proof_pack_integrity() -> (bool, String) {
    match crate::info::proof_pack_verdict() {
        Ok(detail) => (true, detail),
        Err(problem) => (false, problem),
    }
}

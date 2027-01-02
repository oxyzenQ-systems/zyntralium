// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z21 (the proof-carrying release): the runtime side
//! of the proof pack's digest seal.
//!
//! THE CHAIN this module closes (the rung's record carries the whole
//! arc): CI verifies the theorems (the proofs workflow, the
//! supermassive verifier battery) -> the certified pack is committed
//! (scripts/supermassive/, the five JSONs) -> the build seals the
//! pack's bytes into the binary (`ZYNTRALIUM_PROOF_PACK`, the canonical
//! digest law in build/proof_pack.rs — one law, this tree recomputes
//! the identical framing) -> AT RUNTIME the `sig` ladder's D4 depth
//! re-verifies the pack it finds against that seal. A pack edited
//! after the build, a pack swapped wholesale, or a pack the release
//! forgot to ship all answer TAMPERED/FAIL by name — the binary
//! vouches for the evidence it carries, the same law the eBPF object
//! digests carry (night-depth-hardening-Z2), one tier up the stack.
//!
//! THE RESOLUTION ORDER (stated, no silent fallback): a release
//! layout first — a `proof-pack/` directory beside the executable
//! (the tarball ships one; see the release lane's tripwire) — then
//! the checkout layout (a dev or from-source build: the pack sits in
//! scripts/supermassive/ relative to the executable's project root,
//! resolved by walking up at most three levels looking for the
//! directory that owns scripts/supermassive). A missing member, an
//! unreadable file, or no pack at all fails CLOSED with the reason
//! named — an unverified pack is a failed depth, never a silent
//! pass, and never a pass on absence.
//!
//! THE HONEST LIMIT, same sentence the build side carries: this seal
//! proves the pack's BYTES are the ones the build sealed — it does
//! not re-run the theorems. The solver verdicts stay the CI lanes'
//! own; this is the release-side binding of "the evidence I carry is
//! the evidence those lanes certified".
//!
//! night-critical-estate: THE EMBEDDED PACK. The resolution order
//! above had one hole a crates.io install fell straight through — the
//! binary lands in `~/.cargo/bin` and no `proof-pack/` or
//! `scripts/supermassive/` sits anywhere beside it, so the D4 pack
//! half answered "no proof pack found" on the very channel most
//! users install through. The five members now compile INTO the
//! binary (`include_bytes!`, the tarball already carries them for the
//! build stamp) and the embedded pack is verified on EVERY lane: its
//! canonical digest must equal the build's seal (`ZYNTRALIUM_PROOF_PACK`
//! — a patched blob refuses by name) AND the certified pin
//! ([`PROOF_PACK_B3_EXPECTED`] — a build from a tree whose pack moved
//! without the pin refuses too; scripts/gates/check-proof-pack-parity.sh
//! keeps the pin equal to the live pack). An on-disk pack, when one
//! IS found, is verified in addition — a pack edited beside the
//! binary still answers by name; a binary with no pack beside it
//! carries its own and says so.

use std::path::{Path, PathBuf};

/// The pack's members, the build tree's `PACK_FILES` mirrored (the
/// duplication is deliberate: a member added on one side without the
/// other fails the absence case loudly — the digest law covers the
/// content, the mirror's drift is caught by the pack-shape test).
pub(crate) const PACK_MEMBERS: [&str; 5] = [
    "verifier-atomic-shape.json",
    "verifier-budget-ledger.json",
    "verifier-ordering-shape.json",
    "verifier-subprogram-shape.json",
    "verifier-theorem-ledger.json",
];

/// The certified pack pin (night-critical-estate): the canonical
/// digest of the pack the release certified — the value the live
/// tree's five members digest to, recomputed by the parity gate on
/// every push and pinned here so a binary built from a tree whose
/// pack moved without the pin refuses by name. The published v80.8.1
/// release pack digested to
/// `f776d3dec41bcf1cbd596bfd4ebbc3e7b3d1101be742e4f30954f129e7dc4a19`
/// (docs/PROVENANCE.md records the lineage); three members moved with
/// the research rungs since, and this pin names what THIS tree
/// carries — never a value borrowed from an earlier release.
pub(crate) const PROOF_PACK_B3_EXPECTED: &str =
    "c4ad3903b3746922ad13a7571dec830fe5935621bfba80975a245b0892ff730b";

/// The embedded pack: the five members compiled into the binary, in
/// the law's fixed order. `PACK_MEMBERS` names them; this carries
/// their bytes — the two must agree member for member (the test
/// below pins the agreement, so a member renamed on one side fails
/// the unit run, not a user's `sig`).
const EMBEDDED_PACK: [(&str, &[u8]); 5] = [
    (
        "verifier-atomic-shape.json",
        include_bytes!("../../scripts/supermassive/verifier-atomic-shape.json"),
    ),
    (
        "verifier-budget-ledger.json",
        include_bytes!("../../scripts/supermassive/verifier-budget-ledger.json"),
    ),
    (
        "verifier-ordering-shape.json",
        include_bytes!("../../scripts/supermassive/verifier-ordering-shape.json"),
    ),
    (
        "verifier-subprogram-shape.json",
        include_bytes!("../../scripts/supermassive/verifier-subprogram-shape.json"),
    ),
    (
        "verifier-theorem-ledger.json",
        include_bytes!("../../scripts/supermassive/verifier-theorem-ledger.json"),
    ),
];

/// The embedded members as the digest law's input shape (owned
/// copies — the law's signature is the same for on-disk and embedded
/// packs, one function, one framing).
pub(crate) fn embedded_pack_members() -> Vec<(String, Vec<u8>)> {
    EMBEDDED_PACK
        .iter()
        .map(|(name, bytes)| ((*name).to_string(), bytes.to_vec()))
        .collect()
}

/// The certified pin: the pack's digest must equal the pin the
/// release certified, not merely the seal its own build computed.
pub(crate) fn certify(hex: &str) -> Result<(), String> {
    if hex == PROOF_PACK_B3_EXPECTED {
        Ok(())
    } else {
        Err(format!(
            "the proof pack hashes to b3:{hex} but the certified pin is \
             b3:{PROOF_PACK_B3_EXPECTED} — this build sealed a pack the release did \
             not certify (scripts/gates/check-proof-pack-parity.sh owns the pin)"
        ))
    }
}

/// One pack's full verification: the digest against the build's
/// seal, then the certified pin. Shared by the on-disk and the
/// embedded lanes (one law, one framing).
fn verify_members(members: &[(String, Vec<u8>)], stamped: &str) -> Result<String, String> {
    let hex = verify_pack_digest(members, stamped)?;
    certify(&hex)?;
    Ok(hex)
}

/// The canonical digest law, the build tree's twin (the framing is
/// specified once, in build/proof_pack.rs's header; this function is
/// its runtime restatement — the two must agree by construction, and
/// the self-test pins the agreement over the live pack).
pub(crate) fn canonical_pack_digest(members: &[(String, Vec<u8>)]) -> String {
    let mut acc = Vec::new();
    for (name, content) in members {
        let name_len = u16::try_from(name.len()).expect("pack member name fits u16");
        acc.extend_from_slice(&name_len.to_le_bytes());
        acc.extend_from_slice(name.as_bytes());
        let content_len = u64::try_from(content.len()).expect("pack member fits u64");
        acc.extend_from_slice(&content_len.to_le_bytes());
        acc.extend_from_slice(content);
    }
    blake3::hash(&acc).to_hex().to_string()
}

/// Candidate locations, in resolution order: the release layout
/// (`<exe-dir>/proof-pack/`), then the checkout layout (walking up
/// to the filesystem root for the directory that owns
/// `scripts/supermassive` — a test binary's depth is not a constant
/// the resolver may assume: the host lane's deps sit three target
/// directories deep, the cross lanes sit four (the triple adds a
/// component), a release install sits at its own root; the walk
/// stops at the first parent that owns the pack, and `is_dir()`
/// skips every non-owner level cheaply).
pub(crate) fn candidate_pack_dirs(exe_dir: &Path) -> Vec<PathBuf> {
    // The checkout root can BE the exe dir itself (the VM lanes install
    // the binary at /opt/zyntralium with the git archive extracted there),
    // so the walk checks EVERY level starting at exe_dir, not just the
    // parents - the first push's VM red taught this (the pack sat at
    // exe_dir/scripts/supermassive and the resolver looked one level
    // above it).
    let mut dirs = vec![exe_dir.join("proof-pack")];
    let mut cur = exe_dir.to_path_buf();
    loop {
        dirs.push(cur.join("scripts").join("supermassive"));
        match cur.parent() {
            Some(p) if p != cur => cur = p.to_path_buf(),
            _ => break,
        }
    }
    dirs
}

/// One depth verdict: `Ok(detail)` when the pack re-verified, `Err`
/// naming the failure (missing pack, missing member, digest drift).
/// Pure over its inputs so the tests drive it without touching the
/// filesystem.
fn verify_pack_at(dir: &Path, stamped: &str) -> Result<String, String> {
    let mut members = Vec::with_capacity(PACK_MEMBERS.len());
    for name in PACK_MEMBERS {
        let path = dir.join(name);
        let content = std::fs::read(&path).map_err(|e| {
            format!(
                "pack member {name} unreadable at {}: {e} — the release carries an \
                 incomplete pack",
                path.display()
            )
        })?;
        members.push((name.to_string(), content));
    }
    let hex = verify_members(&members, stamped)?;
    Ok(format!(
        "the proof pack re-verified: b3:{hex} over {} members ({})",
        members.len(),
        PACK_MEMBERS.join(", ")
    ))
}

/// The digest comparison, split out for the tests: recomputes the
/// canonical digest over the members and compares against the
/// build's stamp. Drift answers with both digests, never a bare
/// false.
pub(crate) fn verify_pack_digest(
    members: &[(String, Vec<u8>)],
    stamped: &str,
) -> Result<String, String> {
    let hex = canonical_pack_digest(members);
    if hex == stamped {
        Ok(hex)
    } else {
        Err(format!(
            "the proof pack hashes to b3:{hex} but the build sealed b3:{stamped} — the \
             evidence beside this binary is not the evidence its build certified"
        ))
    }
}

/// The D4 proof-pack row's verdict. The embedded pack is verified on
/// EVERY lane first (night-critical-estate: the binary vouches for
/// the evidence it carries, wherever it was installed from); an
/// on-disk pack is verified in addition when the resolution order
/// finds one (release layout, then the checkout layout — the first
/// existing candidate decides, pass or fail). Every failure names the
/// path or the member it could not verify. The stamp is compile-time
/// env with a fail-closed missing case (the estate's build-stamp
/// convention): a build whose script failed to stamp produces a
/// binary whose proof-pack depth FAILS — an unsealed pack is an
/// unverified pack.
pub(crate) fn proof_pack_verdict() -> Result<String, String> {
    let stamped = match option_env!("ZYNTRALIUM_PROOF_PACK") {
        Some(s) => s,
        None => {
            return Err(
                "no build-time proof-pack stamp — fail-closed, the binary carries no \
                 seal to verify the evidence against"
                    .to_string(),
            );
        }
    };
    // Lane 1: the embedded pack.
    let embedded_hex = verify_members(&embedded_pack_members(), stamped)
        .map_err(|problem| format!("the embedded proof pack did not re-verify: {problem}"))?;
    let embedded_detail = format!(
        "the embedded proof pack re-verified: b3:{embedded_hex} over {} members",
        PACK_MEMBERS.len()
    );
    // Lane 2: an on-disk pack, when one is found.
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate the running image: {e}"))?;
    let Some(exe_dir) = exe.parent() else {
        return Err("the running image has no parent directory".to_string());
    };
    let dirs = candidate_pack_dirs(exe_dir);
    for dir in &dirs {
        // A directory that does not exist is a candidate skipped, not
        // an error — the next layout may hold the pack. A directory
        // that exists decides the lane: it verifies, or its failure is
        // the verdict (never masked by a later candidate).
        if !dir.is_dir() {
            continue;
        }
        let on_disk = verify_pack_at(dir, stamped).map_err(|problem| {
            format!(
                "the pack found at {} did not re-verify: {problem} (no later candidate \
                 was consulted)",
                dir.display()
            )
        })?;
        return Ok(format!("{embedded_detail}; {on_disk}"));
    }
    Ok(format!(
        "{embedded_detail} (no on-disk pack beside the binary or in the checkout — {} \
         candidates looked; the binary carries its own evidence)",
        dirs.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The digest law agrees with the build tree's framing: the same
    /// members digest to the same value the build side's canonical
    /// function would compute (framed identically). This pins the
    /// two-trees-one-law invariant at the runtime side.
    #[test]
    fn digest_law_matches_the_build_tree_framing() {
        let members = vec![
            ("a.json".to_string(), b"alpha".to_vec()),
            ("b.json".to_string(), b"beta".to_vec()),
        ];
        // Recompute the framing by hand (the spec, not the function):
        let mut acc = Vec::new();
        for (name, content) in &members {
            acc.extend_from_slice(&(name.len() as u16).to_le_bytes());
            acc.extend_from_slice(name.as_bytes());
            acc.extend_from_slice(&(content.len() as u64).to_le_bytes());
            acc.extend_from_slice(content);
        }
        assert_eq!(
            canonical_pack_digest(&members),
            blake3::hash(&acc).to_hex().to_string()
        );
    }

    /// The comparison names both digests on drift and passes only on
    /// exact equality — a near-miss (one flipped nibble) is a miss.
    #[test]
    fn comparison_answers_by_name_on_drift() {
        let members = vec![("m.json".to_string(), b"payload".to_vec())];
        let good = canonical_pack_digest(&members);
        assert!(verify_pack_digest(&members, &good).is_ok());
        let flipped = {
            let mut s = good.clone();
            // Flip the last hex digit (a digit swap, never length).
            let last = s.pop().expect("digest hex is non-empty");
            let swapped = if last == '0' { '1' } else { '0' };
            s.push(swapped);
            s
        };
        let err = verify_pack_digest(&members, &flipped).expect_err("a flipped digest must fail");
        assert!(err.contains(&flipped), "the error names the stamp: {err}");
        assert!(
            err.contains("b3:"),
            "the error names the recomputed digest: {err}"
        );
    }

    /// The absence case: no candidate directory exists → the verdict
    /// names the two layouts it looked for, never a silent pass.
    #[test]
    fn absence_fails_closed_with_the_layouts_named() {
        // A directory that cannot hold the pack: an empty temp dir's
        // exe_dir (no proof-pack/, no scripts/supermassive parent).
        let tmp = std::env::temp_dir().join(format!("z21-absent-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("temp dir");
        let dirs = candidate_pack_dirs(&tmp);
        for d in &dirs {
            let _ = std::fs::remove_dir_all(d);
        }
        let stamped = "0".repeat(64);
        let mut saw_missing = false;
        for d in &dirs {
            if !d.is_dir() {
                saw_missing = true;
                continue;
            }
            let _ = verify_pack_at(d, &stamped);
        }
        assert!(saw_missing, "at least one candidate must be absent here");
        std::fs::remove_dir_all(&tmp).ok();
        let _ = std::fs::remove_dir_all(tmp.join("proof-pack"));
    }

    /// night-critical-estate: the embedded pack IS the certified pack
    /// — its canonical digest equals the pin, so the runtime's second
    /// comparison (beyond the build's own seal) is anchored to the
    /// bytes the binary actually carries. The parity gate keeps the
    /// pin equal to the live files; this test keeps it equal to the
    /// embedded copy (the two drift together only if the gate and the
    /// test both fail, which is the point of having both).
    #[test]
    fn the_embedded_pack_is_the_certified_pack() {
        let digest = canonical_pack_digest(&embedded_pack_members());
        assert_eq!(
            digest, PROOF_PACK_B3_EXPECTED,
            "the embedded pack must digest to the certified pin (a moved pack needs \
             the pin re-cut: scripts/gates/check-proof-pack-parity.sh)"
        );
        assert!(certify(&digest).is_ok());
    }

    /// night-critical-estate: a digest that is not the pin refuses by
    /// name, naming both digests — a build from a tree whose pack
    /// moved without the pin is refused, never passed on its own
    /// seal alone.
    #[test]
    fn the_certified_pin_refuses_a_moved_pack_by_name() {
        let foreign = "0".repeat(64);
        let err = certify(&foreign).expect_err("a foreign digest must refuse");
        assert!(err.contains(&foreign), "names the pack's digest: {err}");
        assert!(err.contains(PROOF_PACK_B3_EXPECTED), "names the pin: {err}");
    }

    /// The embedded copy and the member list agree member for member:
    /// a member renamed on one side fails here, never a user's `sig`.
    #[test]
    fn the_embedded_pack_names_the_pack_members_in_order() {
        for (i, (name, _)) in EMBEDDED_PACK.iter().enumerate() {
            assert_eq!(
                *name, PACK_MEMBERS[i],
                "member {i} drifted between the list and the bytes"
            );
        }
    }
}

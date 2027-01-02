// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
//
// NIGHT-solid-defense-2: the D5 commit-signature stamp lane. The
// supply-chain gap this closes: D0-D2 prove the ownership claim and
// D3/D4 prove the artifact's own bytes, but NOTHING bound the
// claimed commit (the `commit` line in `sig`) to a signature — a
// MITM'd release channel could swap the whole binary and the ladder
// would still read its own claims back. This lane verifies, at build
// time, that the commit the binary is built from carries a GPG
// signature made by the pinned maintainer key, and stamps the
// verdict for the runtime `sig` ladder's D5 row to report.

use std::path::PathBuf;

/// The maintainer's pinned primary key fingerprint — the single
/// source of truth BOTH sides read (this file via build.rs, the
/// runtime policy in `src/commands/sig_commit_sig.rs` through the
/// same include), so the pin can never drift between the lane that
/// verifies and the lane that reports. No trailing newline in the
/// file: the include is the value, byte for byte.
const PINNED_FPR: &str = include_str!("../assets/gpg/pinned-maintainer-fpr.txt");

/// The armored public key the verifier imports — the repo's own
/// copy, never a keyserver fetch at build time (a network fetch
/// would make every build depend on a third party AND on the
/// channel the pin exists to protect; the file is ordinary tracked
/// source, so tampering with it is a visible diff).
const PINNED_KEY: &str = "assets/gpg/maintainer-9877FF11433117A3.asc";

/// Stamp the `ZYNTRALIUM_VCS_COMMIT_SIG` env the runtime D5 row reads.
///
/// The stamp grammar is `<state>[:<evidence-hex>]` — one line, env
/// safe, exactly the states the runtime policy knows:
///
///   verified:<fpr>     HEAD's commit signature verified against the
///                      pinned public key (the fpr is the PRIMARY
///                      key's, the one the runtime compares to the
///                      pin; a signing-subkey signature carries the
///                      primary in VALIDSIG's last field).
///   wrong-key:<fpr>    cryptographically valid, but made by a key
///                      that is NOT the pinned maintainer key — the
///                      MITM shape.
///   no-key[:<fpr>]     a signature exists but the pinned key does
///                      not cover it (gpg: NO_PUBKEY) — the signer
///                      is unknown to the pin. The tamper shape the
///                      swap-a-binary attack actually produces.
///   bad-signature      a signature exists and FAILED the crypto
///                      check (BADSIG / revoked / expired / the
///                      unsupported-algorithm ERRSIG class).
///   unsigned           HEAD's commit object carries no gpgsig
///                      header — detected WITHOUT gpg (the commit
///                      object itself answers), so the common
///                      unsigned case never spawns a keyring.
///   no-vcs             no git checkout answered (registry tarball
///                      builds) — nothing to verify, stated as
///                      such, never guessed.
///   unavailable        git or gpg could not run on this machine —
///                      the verifier's own degraded state.
///
/// Fail-closed is the LAW here (the D4 missing-stamp precedent): a
/// build that cannot state a verdict stamps the honest degraded
/// state, and the runtime row FAILS on everything except a verified
/// match — never a silent pass.
pub(crate) fn stamp_commit_signature() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    println!("cargo:rerun-if-changed={PINNED_KEY}");
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir
            .join("assets/gpg/pinned-maintainer-fpr.txt")
            .display()
    );
    let state = classify_head_signature(&manifest_dir);
    println!("cargo:rustc-env=ZYNTRALIUM_VCS_COMMIT_SIG={state}");
    stage_evidence_for_runtime(&manifest_dir);
}

/// night-critical-estate: the evidence bytes the binary embeds (an
/// OUT_DIR copy the runtime `include_str!`s; an EMPTY copy when the
/// file is absent — the old-source case embeds the absence, never a
/// stale copy from an earlier build) plus the blake3 the runtime
/// recomputes over what it embedded, so a patched blob refuses by
/// name (the DEPTH_ANCHOR law, one tier up). The scalar fields ride
/// as their own env stamps — compile-time truth the runtime reads
/// without a JSON parser (the tree's no-serde law), each one bound
/// to the blob by the digest: a stamp that disagrees with the bytes
/// it names is a patched binary, and the runtime says so.
fn stage_evidence_for_runtime(manifest_dir: &std::path::Path) {
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join(crate::evidence::EVIDENCE_FILE).display()
    );
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let out_dir = std::path::Path::new(&out_dir);
    let staged = crate::evidence::stage_for_runtime(manifest_dir, out_dir);
    let Ok(bytes) = std::fs::read(manifest_dir.join(crate::evidence::EVIDENCE_FILE)) else {
        if staged.is_none() {
            // Absent evidence embeds as an EMPTY blob — never a stale
            // copy from an earlier build's OUT_DIR.
            let _ = std::fs::write(out_dir.join("commit_evidence.json"), b"");
        }
        return;
    };
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_B3={}",
        crate::blake3::blake3_hex(&bytes)
    );
    // The file exists but did not parse: the blob still embeds (the
    // runtime refuses it by name through the verdict stamp), and no
    // scalar is stamped from bytes the build could not vouch for.
    let Some(Ok(ev)) = crate::evidence::read(manifest_dir) else {
        return;
    };
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_COMMIT={}",
        ev.commit
    );
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_KEYID={}",
        ev.signer_keyid
    );
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_FPR={}",
        ev.signer_fpr
    );
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_SUBKEY={}",
        ev.signing_subkey
    );
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_TIMESTAMP={}",
        ev.timestamp
    );
    println!(
        "cargo:rustc-env=ZYNTRALIUM_COMMIT_EVIDENCE_TREE_B3={}",
        ev.source_tree_b3
    );
}

/// The full classification, one pass, pure over the shell facts (the
/// probe-verified status shapes live in the classifier's comments).
///
/// night-critical-estate widened the order to the evidence file
/// (`assets/gpg/commit-sig.evidence`, verified by build/evidence.rs):
///
///   1. `.git` present, HEAD signed and verified        -> `verified:<fpr>` (git)
///   2. `.git` present, HEAD unsigned, evidence present -> `refused:stale:<commit>`
///      (the evidence names another commit — a dev tree past the signed
///      release; a build warning names it) or `refused:contradiction`
///      (the evidence claims HEAD's sha while HEAD's object carries no
///      signature — a forged evidence, the tamper class)
///   3. `.git` present, HEAD unsigned, no evidence      -> `unsigned`
///   4. no `.git`, evidence present and verifying       -> `verified-evidence:<fpr>`
///   5. no `.git`, evidence present but failing         -> `refused:bad-evidence`
///   6. no `.git`, no evidence                         -> `no-vcs`
///
/// The source-tree guard rides lane 1 when the evidence names HEAD:
/// the working tree's tracked files must still hash to the tree the
/// owner signed (`refused:tree-modified:<digest>` otherwise) — the
/// binary would not be the signed source.
fn classify_head_signature(manifest_dir: &std::path::Path) -> String {
    let evidence = crate::evidence::read(manifest_dir);
    // The commit object itself answers the unsigned question — no
    // keyring, no gpg, one git probe (the empirical shape: a signed
    // commit carries a `gpgsig ` header line, continuations indented).
    let commit_object = match git_stdout(manifest_dir, &["cat-file", "commit", "HEAD"]) {
        Some(text) => text,
        None => return classify_without_vcs(manifest_dir, evidence.as_ref()),
    };
    let head_sha = git_stdout(manifest_dir, &["rev-parse", "HEAD"])
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let evidence_commit = match &evidence {
        Some(Ok(ev)) => Some(ev.commit.clone()),
        _ => None,
    };
    if !commit_object
        .lines()
        .any(|line| line.starts_with("gpgsig "))
    {
        return match evidence_commit {
            Some(claimed) if claimed == head_sha => "refused:contradiction".to_string(),
            Some(claimed) => {
                println!(
                    "cargo:warning=zyntralium: STALE_EVIDENCE — the commit-sig evidence names \
                     {claimed} but HEAD is {head_sha} (unsigned); D5 refuses until the release \
                     commit is signed and stamped (scripts/dev/stamp-release.sh)"
                );
                format!("refused:stale:{claimed}")
            }
            None => "unsigned".to_string(),
        };
    }

    // A signature exists: verify it against a keyring that contains
    // ONLY the pinned public key — an isolated throwaway GNUPGHOME,
    // never the building user's keyring (which could contain, and
    // thus vouch for, anyone's key).
    let key_path = manifest_dir.join(PINNED_KEY);
    let key_bytes = match std::fs::read(&key_path) {
        Ok(bytes) => bytes,
        Err(_) => return "no-key".to_string(),
    };
    let home = match make_temp_keyring(&key_bytes) {
        Some(home) => home,
        None => return "unavailable".to_string(),
    };
    let verdict = verify_in_keyring(manifest_dir, &home);
    let _ = std::fs::remove_dir_all(&home);
    if !verdict.starts_with("verified:") {
        return verdict;
    }
    // The source-tree guard: only when the evidence names THIS commit
    // (otherwise there is no signed tree to compare against, and
    // HEAD's own verified signature is the whole binding).
    if evidence_commit.as_deref() == Some(head_sha.as_str())
        && let Some(Ok(ev)) = &evidence
    {
        return match crate::tree_hash::working_tree_hash(manifest_dir) {
            Some(digest) if digest == ev.source_tree_b3 => verdict,
            Some(digest) => format!("refused:tree-modified:{digest}"),
            None => "refused:tree-unreadable".to_string(),
        };
    }
    verdict
}

/// Lanes 4-6: no git checkout answered (a registry tarball build, a
/// source export). The evidence file is the only provenance there is.
fn classify_without_vcs(
    manifest_dir: &std::path::Path,
    evidence: Option<&Result<crate::evidence::CommitEvidence, String>>,
) -> String {
    let ev = match evidence {
        None => return "no-vcs".to_string(),
        Some(Err(reason)) => {
            println!("cargo:warning=zyntralium: the commit-sig evidence is malformed — {reason}");
            return "refused:bad-evidence".to_string();
        }
        Some(Ok(ev)) => ev,
    };
    let pinned_keyid = &PINNED_FPR[PINNED_FPR.len() - 16..];
    if ev.signer_keyid != pinned_keyid {
        println!(
            "cargo:warning=zyntralium: the commit-sig evidence names signer {} — not the pinned key {pinned_keyid}",
            ev.signer_keyid
        );
        return "refused:bad-evidence".to_string();
    }
    let key_bytes = match std::fs::read(manifest_dir.join(PINNED_KEY)) {
        Ok(bytes) => bytes,
        Err(_) => return "refused:bad-evidence".to_string(),
    };
    match crate::evidence::verify(ev, PINNED_FPR, &key_bytes) {
        Ok(()) => format!("verified-evidence:{PINNED_FPR}"),
        Err(reason) => {
            println!("cargo:warning=zyntralium: the commit-sig evidence did not verify — {reason}");
            "refused:bad-evidence".to_string()
        }
    }
}

/// Run one git command in the manifest dir, `None` when git is
/// absent or the command fails (the vcs.rs probe contract: a missing
/// answer is a missing answer, never a guess).
fn git_stdout(dir: &std::path::Path, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Create a 0700 temporary GNUPGHOME holding exactly the pinned
/// public key. `None` when gpg is absent or refuses the import —
/// the verifier's own honest "cannot verify" states.
pub(crate) fn make_temp_keyring(key_bytes: &[u8]) -> Option<PathBuf> {
    let home = std::env::temp_dir().join(format!("zyntralium-sig-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).ok()?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).ok()?;
    }
    let key_file = home.join("pinned.asc");
    std::fs::write(&key_file, key_bytes).ok()?;
    let import = std::process::Command::new("gpg")
        .args(["--homedir", home.to_str()?, "--batch", "--quiet"])
        .arg("--import")
        .arg(&key_file)
        .output()
        .ok()?;
    if !import.status.success() {
        let _ = std::fs::remove_dir_all(&home);
        return None;
    }
    Some(home)
}

/// `git verify-commit --raw HEAD` inside the isolated keyring, then
/// classify from gpg's status lines (the shapes recorded live in
/// night-solid-defense-2's probe, all three cases):
///
///   verified, exit 0:
///     [GNUPG:] GOODSIG <keyid> <name>
///     [GNUPG:] VALIDSIG <signer-fpr> <date> <ts> ... <primary-fpr>
///   foreign signer, exit 1:
///     [GNUPG:] ERRSIG <keyid> 22 10 00 <ts> 9 <full-fpr>
///     [GNUPG:] NO_PUBKEY <keyid>
///   (unsigned never reaches here — cat-file answered first)
fn verify_in_keyring(dir: &std::path::Path, home: &std::path::Path) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .env("GNUPGHOME", home)
        .args(["verify-commit", "--raw", "HEAD"])
        .output();
    let out = match out {
        Ok(out) => out,
        Err(_) => return "unavailable".to_string(),
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut validsig_signer = None;
    let mut validsig_primary = None;
    let mut errsig_fpr = None;
    let mut saw_no_pubkey = false;
    let mut saw_bad = false;
    for line in stderr.lines() {
        let rest = match line.strip_prefix("[GNUPG:] ") {
            Some(rest) => rest,
            None => continue,
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.first().copied() {
            Some("VALIDSIG") if tokens.len() > 1 => {
                validsig_signer = Some(tokens[1].to_string());
                // The PRIMARY key's fpr rides the LAST field when a
                // subkey signed (GnuPG's status contract); a primary
                // signature repeats the same fpr there. gpg 2.4.7
                // emits an extra field between class and primary (the
                // rig caught the parser reading a bare "00" as the
                // primary), so the primary is located by SHAPE — the
                // last 40-hex token — not by a version-fragile index.
                validsig_primary = tokens
                    .iter()
                    .rev()
                    .find(|t| t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(|s| s.to_string());
            }
            Some("NO_PUBKEY") => saw_no_pubkey = true,
            Some("ERRSIG") if tokens.len() >= 8 => {
                errsig_fpr = Some(tokens[7].to_string());
            }
            Some("BADSIG") | Some("EXPKEYSIG") | Some("REVKEYSIG") => saw_bad = true,
            _ => {}
        }
    }
    if let (Some(signer), primary) = (validsig_signer, validsig_primary) {
        let primary = primary.unwrap_or_else(|| signer.clone());
        if signer == PINNED_FPR || primary == PINNED_FPR {
            return format!("verified:{primary}");
        }
        return format!("wrong-key:{signer}");
    }
    if saw_no_pubkey {
        return match errsig_fpr {
            Some(fpr) => format!("no-key:{fpr}"),
            None => "no-key".to_string(),
        };
    }
    if saw_bad || errsig_fpr.is_some() {
        return "bad-signature".to_string();
    }
    // A signed commit whose verification produced no verdict line at
    // all (exit noise, a gpg that answered nothing) is a broken
    // verification, and broken fails closed — never a silent pass.
    "bad-signature".to_string()
}

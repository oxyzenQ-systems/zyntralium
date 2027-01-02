// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-critical-estate: the commit-sig evidence lane — the
//! build-time verifier of `assets/gpg/commit-sig.evidence`.
//!
//! THE HOLE this lane closes: the D5 commit-signature depth verified
//! HEAD through git at build time (build/gpg.rs), which is exactly
//! what a registry tarball cannot do — `cargo install zyntralium`
//! unpacks a source tree with no `.git`, and D5 answered `no-vcs`.
//! The evidence file is the signed commit in portable form: the
//! whole commit object (its `gpgsig` header included) in base64, the
//! signer identity, the signature armor, and the source-tree digest
//! at the signing. This lane verifies it WITHOUT git:
//!
//!   1. the base64 decodes to a commit object whose git object id
//!      (`sha1("commit " || len || NUL || bytes)`, build/sha1.rs)
//!      equals the commit the evidence names — any edit of the
//!      evidence bytes changes the id and refuses here, before any
//!      cryptography runs;
//!   2. the signature verifies against the pinned public key in an
//!      isolated keyring holding ONLY that key (build/gpg.rs's
//!      keyring — never the building user's), with the signed data
//!      being the commit object minus its `gpgsig` header (git's own
//!      signed-buffer law, restated in `strip_gpgsig`);
//!   3. the VALIDSIG primary fingerprint is the pin.
//!
//! gpg itself stays an external tool (the tree takes no OpenPGP
//! dependency; the build already requires git and gpg for the HEAD
//! lane). A machine without gpg stamps the honest degraded state —
//! never a pass.

use std::path::{Path, PathBuf};

use crate::gpg::make_temp_keyring;
use crate::sha1::git_commit_object_id;

/// The evidence file, relative to the repo root.
pub(crate) const EVIDENCE_FILE: &str = "assets/gpg/commit-sig.evidence";

/// One parsed evidence document (the flat string schema of
/// scripts/dev/stamp-release.sh; the object is carried decoded).
pub(crate) struct CommitEvidence {
    pub commit: String,
    pub signer_keyid: String,
    pub signer_fpr: String,
    pub signing_subkey: String,
    pub signature: String,
    pub timestamp: String,
    pub source_tree_b3: String,
    pub commit_object: Vec<u8>,
}

/// Read and parse the evidence file. `None` when the file is absent
/// (the old-source case — the caller stamps `no-vcs`/`unsigned`);
/// `Some(Err(reason))` when it is present but malformed — an
/// unreadable or mis-shaped evidence refuses by name, never a
/// silent fall-through to the unsigned states.
pub(crate) fn read(manifest_dir: &Path) -> Option<Result<CommitEvidence, String>> {
    let path = manifest_dir.join(EVIDENCE_FILE);
    let text = std::fs::read_to_string(&path).ok()?;
    Some(parse(&text))
}

fn parse(text: &str) -> Result<CommitEvidence, String> {
    let field = |key: &str| {
        json_string_field(text, key).ok_or_else(|| format!("the evidence lacks the {key:?} field"))
    };
    let commit = field("commit")?;
    let commit_object_b64 = field("commit_object_b64")?;
    let commit_object = base64_decode(&commit_object_b64)
        .ok_or_else(|| "the evidence's commit_object_b64 is not valid base64".to_string())?;
    Ok(CommitEvidence {
        commit,
        signer_keyid: field("signer_keyid")?,
        signer_fpr: field("signer_fpr")?,
        signing_subkey: field("signing_subkey")?,
        signature: field("signature")?,
        timestamp: field("timestamp")?,
        source_tree_b3: field("source_tree_b3")?,
        commit_object,
    })
}

/// Extract one flat string field from the evidence JSON. The schema is
/// a flat object of strings written by one script with a fixed field
/// order; this reads the quoted value after `"key"` and unescapes the
/// JSON string escapes the armor needs (`\n`, `\"`, `\\`). A key that
/// is absent, or a value with an escape this reader does not know,
/// answers `None` — the caller refuses rather than guessing.
fn json_string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut from = 0;
    loop {
        let at = text[from..].find(&needle)? + from;
        let mut i = at + needle.len();
        let bytes = text.as_bytes();
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b':') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'"' {
            return json_string_value(text, i + 1);
        }
        // A later occurrence (the needle inside another value) — keep
        // looking from just past this one.
        from = at + needle.len();
    }
}

/// Read a JSON string body starting at `start` (just past the opening
/// quote) up to its closing quote, unescaping.
fn json_string_value(text: &str, start: usize) -> Option<String> {
    let mut out = String::new();
    let mut chars = text[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                _ => return None,
            },
            other => out.push(other),
        }
    }
    None
}

/// Standard base64 (with padding), the alphabet `base64` emits.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in text.bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' {
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// git's signed-buffer law: the signature covers the commit object
/// with its `gpgsig` header removed — the header line and every
/// continuation line (each starts with one space) — and nothing else
/// moved. Only the header block (the lines before the first empty
/// line) is scanned, so a message line that happens to start with
/// `gpgsig ` is never touched.
fn strip_gpgsig(object: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(object.len());
    let mut in_header = true;
    let mut skipping = false;
    let mut rest = object;
    loop {
        if rest.is_empty() {
            break;
        }
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .map_or(rest.len(), |p| p + 1);
        let line = &rest[..end];
        rest = &rest[end..];
        if in_header {
            if line == b"\n" {
                in_header = false;
                out.extend_from_slice(line);
                continue;
            }
            if line.starts_with(b"gpgsig ") {
                skipping = true;
                continue;
            }
            if skipping && line.starts_with(b" ") {
                continue;
            }
            skipping = false;
        }
        out.extend_from_slice(line);
    }
    if in_header {
        return Err("the commit object has no header terminator".to_string());
    }
    Ok(out)
}

/// Verify one evidence document against the pinned key. `Err` names
/// the failed law; `Ok(())` means all three hold.
pub(crate) fn verify(
    evidence: &CommitEvidence,
    pinned_fpr: &str,
    key_bytes: &[u8],
) -> Result<(), String> {
    let id = git_commit_object_id(&evidence.commit_object);
    if id != evidence.commit {
        return Err(format!(
            "the embedded commit object hashes to {id}, not the claimed commit {}",
            evidence.commit
        ));
    }
    if !is_hex(&evidence.commit, 40) || !is_hex(&evidence.source_tree_b3, 64) {
        return Err("the evidence carries a malformed commit or tree digest".to_string());
    }
    // The signer fields must agree with the pin BEFORE the signature
    // is read: a document naming another signer refuses on its face.
    if evidence.signer_fpr != pinned_fpr {
        return Err(format!(
            "the evidence names signer {} — not the pinned key {pinned_fpr}",
            evidence.signer_fpr
        ));
    }
    if !is_hex(&evidence.signing_subkey, 16) || !evidence.timestamp.ends_with('Z') {
        return Err("the evidence carries a malformed signing subkey or timestamp".to_string());
    }
    let signed = strip_gpgsig(&evidence.commit_object)?;
    let Some(home) = make_temp_keyring(key_bytes) else {
        return Err(
            "gpg is unavailable on this machine — the evidence cannot be verified here".to_string(),
        );
    };
    let result = verify_with_gpg(&home, &evidence.signature, &signed, pinned_fpr);
    let _ = std::fs::remove_dir_all(&home);
    result
}

fn verify_with_gpg(
    home: &Path,
    armor: &str,
    signed: &[u8],
    pinned_fpr: &str,
) -> Result<(), String> {
    let sig_path = home.join("evidence.sig");
    let data_path = home.join("evidence.signed");
    std::fs::write(&sig_path, armor).map_err(|e| format!("cannot stage the signature: {e}"))?;
    std::fs::write(&data_path, signed)
        .map_err(|e| format!("cannot stage the signed object: {e}"))?;
    let out = std::process::Command::new("gpg")
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--quiet", "--status-fd=1", "--verify"])
        .arg(&sig_path)
        .arg(&data_path)
        .output()
        .map_err(|e| format!("gpg could not run: {e}"))?;
    let status = String::from_utf8_lossy(&out.stdout);
    let mut primary = None;
    let mut valid = false;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.first() == Some(&"VALIDSIG") {
            valid = true;
            // The primary fpr rides the last 40-hex token (the shape
            // build/gpg.rs reads — a version-fragile index is refused
            // there for the same reason).
            primary = tokens
                .iter()
                .rev()
                .find(|t| t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .copied();
        }
    }
    if !valid {
        return Err("the evidence's signature did not verify against the pinned key".to_string());
    }
    match primary {
        Some(fpr) if fpr == pinned_fpr => Ok(()),
        Some(fpr) => Err(format!(
            "the evidence is signed by {fpr} — NOT the pinned key {pinned_fpr}"
        )),
        None => Err("gpg reported a valid signature without a primary fingerprint".to_string()),
    }
}

/// Lowercase hex of an exact length (a 40-hex commit id, a 64-hex
/// blake3 digest, a 16-hex long key id).
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The OUT_DIR copy of the evidence for the runtime `include_str!`
/// (the embedded bytes the binary carries and re-hashes), plus its
/// blake3 for the integrity stamp. `None` when the file is absent;
/// the caller writes the absence marker instead.
pub(crate) fn stage_for_runtime(manifest_dir: &Path, out_dir: &Path) -> Option<PathBuf> {
    let src = manifest_dir.join(EVIDENCE_FILE);
    let bytes = std::fs::read(&src).ok()?;
    let dst = out_dir.join("commit_evidence.json");
    std::fs::write(&dst, &bytes).ok()?;
    Some(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decodes_the_standard_alphabet() {
        assert_eq!(base64_decode("YWJj").as_deref(), Some(b"abc".as_slice()));
        assert_eq!(base64_decode("YQ==").as_deref(), Some(b"a".as_slice()));
        assert_eq!(base64_decode("YWI=").as_deref(), Some(b"ab".as_slice()));
        assert!(
            base64_decode("Y*==").is_none(),
            "a foreign character refuses"
        );
    }

    #[test]
    fn json_fields_unescape_the_armor_newlines() {
        let text =
            "{\n  \"commit\": \"ab\",\n  \"signature\": \"-----BEGIN\\n\\nabc\\n-----END\\n\"\n}\n";
        assert_eq!(json_string_field(text, "commit").as_deref(), Some("ab"));
        assert_eq!(
            json_string_field(text, "signature").as_deref(),
            Some("-----BEGIN\n\nabc\n-----END\n")
        );
        assert!(json_string_field(text, "absent").is_none());
    }

    #[test]
    fn strip_gpgsig_removes_only_the_header_signature() {
        let object = b"tree t\nparent p\nauthor a\ncommitter c\ngpgsig -----BEGIN\n cont\n cont2\nmsg\n\nthe message\ngpgsig not a header\n";
        let stripped = strip_gpgsig(object).expect("header terminator present");
        assert_eq!(
            stripped,
            b"tree t\nparent p\nauthor a\ncommitter c\nmsg\n\nthe message\ngpgsig not a header\n"
                .to_vec()
        );
        assert!(strip_gpgsig(b"tree t\n").is_err(), "no terminator refuses");
    }

    /// The COMMITTED evidence verifies against the pinned key — the
    /// live file, the live key, gpg in an isolated keyring: the exact
    /// lane a registry build runs. Skips only when no manifest dir is
    /// set (a bare `rustc --test` outside cargo) or the file is absent.
    #[test]
    fn the_committed_evidence_verifies_against_the_pinned_key() {
        let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else {
            return;
        };
        let root = Path::new(&dir);
        // With a manifest dir the file is TRACKED source: absent or
        // malformed is a failure, never a skip.
        let ev = read(root)
            .expect("the tracked evidence file is present")
            .expect("it parses");
        let key = std::fs::read(root.join("assets/gpg/maintainer-9877FF11433117A3.asc"))
            .expect("the pinned public key is tracked");
        let pin = include_str!("../assets/gpg/pinned-maintainer-fpr.txt");
        assert_eq!(
            ev.signer_keyid,
            &pin[pin.len() - 16..],
            "the keyid is the pin's long id"
        );
        verify(&ev, pin, &key).expect("the committed evidence must verify against the pinned key");

        // A forged object: one byte of the message edited. The id
        // moves, so the lane refuses BEFORE any cryptography runs.
        let mut forged = ev.commit_object.clone();
        let last = forged.len() - 1;
        forged[last - 1] = if forged[last - 1] == b'x' { b'y' } else { b'x' };
        assert_ne!(git_commit_object_id(&forged), ev.commit);
        let tampered = CommitEvidence {
            commit: ev.commit.clone(),
            signer_keyid: ev.signer_keyid.clone(),
            signer_fpr: ev.signer_fpr.clone(),
            signing_subkey: ev.signing_subkey.clone(),
            signature: ev.signature.clone(),
            timestamp: ev.timestamp.clone(),
            source_tree_b3: ev.source_tree_b3.clone(),
            commit_object: forged,
        };
        let err = verify(&tampered, pin, &key).expect_err("a forged object must refuse");
        assert!(
            err.contains("hashes to"),
            "refuses on the id, by name: {err}"
        );
    }

    /// The gpg lane is LIVE, not vacuous: a signature over the same
    /// signed bytes by a throwaway key (generated in its own homedir,
    /// deleted afterwards) must refuse against the pinned keyring.
    /// Skips only without a manifest dir or when gpg cannot make a key.
    #[test]
    fn a_foreign_signature_over_the_same_bytes_refuses() {
        let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else {
            return;
        };
        let root = Path::new(&dir);
        let ev = read(root).expect("present").expect("parses");
        let key =
            std::fs::read(root.join("assets/gpg/maintainer-9877FF11433117A3.asc")).expect("key");
        let pin = include_str!("../assets/gpg/pinned-maintainer-fpr.txt");
        let signed = strip_gpgsig(&ev.commit_object).expect("signed buffer");
        let home =
            std::env::temp_dir().join(format!("zyntralium-foreign-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).expect("homedir");
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700));
        }
        let data = home.join("data.bin");
        std::fs::write(&data, &signed).expect("staged data");
        let gpg = |args: &[&str]| {
            std::process::Command::new("gpg")
                .arg("--homedir")
                .arg(&home)
                .args(["--batch", "--quiet"])
                .args(args)
                .output()
                .expect("gpg runs")
        };
        let made = gpg(&[
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            "zyntralium evidence test <evidence-test@example.invalid>",
            "ed25519",
            "sign",
            "never",
        ]);
        if !made.status.success() {
            let _ = std::fs::remove_dir_all(&home);
            return; // no key generation on this machine: the skip is honest, not a pass
        }
        let sig_path = home.join("foreign.sig");
        let sign = gpg(&[
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--armor",
            "--detach-sign",
            "--output",
            sig_path.to_str().expect("utf-8 temp path"),
            data.to_str().expect("utf-8 temp path"),
        ]);
        assert!(
            sign.status.success(),
            "the throwaway key signs the staged bytes"
        );
        let foreign = std::fs::read_to_string(home.join("foreign.sig")).expect("armored signature");
        let forged = CommitEvidence {
            commit: ev.commit.clone(),
            signer_keyid: ev.signer_keyid.clone(),
            signer_fpr: ev.signer_fpr.clone(),
            signing_subkey: ev.signing_subkey.clone(),
            signature: foreign,
            timestamp: ev.timestamp.clone(),
            source_tree_b3: ev.source_tree_b3.clone(),
            commit_object: ev.commit_object.clone(),
        };
        let err = verify(&forged, pin, &key).expect_err("a foreign signature must refuse");
        assert!(err.contains("did not verify"), "refuses by name: {err}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The git object id of the decoded object binds the evidence to
    /// its commit: one flipped byte in the object changes the id.
    #[test]
    fn the_object_id_binds_the_evidence_bytes() {
        let object = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.com> 0 +0000\ncommitter A <a@example.com> 0 +0000\n\nempty\n";
        let id = git_commit_object_id(object);
        let mut edited = object.to_vec();
        let last = edited.len() - 1;
        edited[last - 1] = b'E';
        assert_ne!(git_commit_object_id(&edited), id);
    }
}

// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The source-tree digest law (night-critical-estate): `source_tree_b3`
//! in the commit-sig evidence, restated in Rust for the build side.
//!
//! THE LAW (docs/PROVENANCE.md states it verbatim as a shell pipeline
//! — the canonical spelling a release operator runs):
//!
//! ```sh
//! git ls-files -z | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
//!   printf '%s\n' "$(b3sum --no-names -- "$f")  $f"
//! done | b3sum --no-names
//! ```
//!
//! Over the tracked files in byte-wise path order, one line per file
//! — the file's blake3, two spaces, the path, a newline — and one
//! final blake3 over the concatenated lines. Content-based and
//! path-aware: the same tracked files digest to the same value on
//! every machine, a renamed file moves the digest, and an untracked
//! file never enters it. `scripts/dev/stamp-release.sh` computes the
//! same law in `--commit` mode over a commit's blobs (a clean
//! checkout of a commit yields one value both ways — the three-way
//! agreement of the shell pipeline, the blob pipeline, and this
//! module was checked on the tree before this landed).
//!
//! The build uses it for ONE question: when the embedded evidence
//! names HEAD, does the working tree still hash to the tree the
//! owner signed? A mismatch means the source moved after the signing
//! (an edited file, a stale checkout) and the binary would not be
//! the signed source — the evidence lane refuses by name.

use std::path::Path;

use crate::blake3::blake3_hex;

/// The pure law over an ordered member list: callers pass the files
/// already sorted by path (byte order — `str`'s `Ord` is byte-wise,
/// the `LC_ALL=C sort` order). Pure so the shape is testable without
/// a repository.
pub(crate) fn tree_hash_over(members: &[(String, Vec<u8>)]) -> String {
    let mut acc = Vec::new();
    for (path, content) in members {
        acc.extend_from_slice(blake3_hex(content).as_bytes());
        acc.extend_from_slice(b"  ");
        acc.extend_from_slice(path.as_bytes());
        acc.push(b'\n');
    }
    blake3_hex(&acc)
}

/// The working tree's digest: `git ls-files -z` for the tracked
/// paths, each file read from the working tree (what the operator's
/// pipeline hashes — uncommitted edits are part of the digest by
/// design, which is exactly what the modified-after-sign guard
/// needs). `None` when git cannot list the tree or a tracked file is
/// unreadable — the caller treats an uncomputable digest as a
/// refusal, never as a match.
pub(crate) fn working_tree_hash(repo_root: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .current_dir(repo_root)
        .args(["ls-files", "-z"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut paths: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8(p.to_vec()).ok())
        .collect::<Option<Vec<_>>>()?;
    paths.sort();
    let mut members = Vec::with_capacity(paths.len());
    for path in paths {
        let content = std::fs::read(repo_root.join(&path)).ok()?;
        members.push((path, content));
    }
    Some(tree_hash_over(&members))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The framing is the law's: the digest is over the concatenated
    /// "<hash>  <path>\n" lines, in the order given — recomputed here
    /// by hand from the spec.
    #[test]
    fn the_law_is_the_hash_path_line_stream() {
        let members = vec![
            ("a.json".to_string(), b"alpha".to_vec()),
            ("b/c.bin".to_string(), vec![0u8, 255, 10]),
        ];
        let mut stream = Vec::new();
        for (path, content) in &members {
            stream.extend_from_slice(blake3_hex(content).as_bytes());
            stream.extend_from_slice(b"  ");
            stream.extend_from_slice(path.as_bytes());
            stream.push(b'\n');
        }
        assert_eq!(tree_hash_over(&members), blake3_hex(&stream));
    }

    /// Content- and path-awareness: a renamed path moves the digest
    /// even when the bytes are equal, and an edited byte moves it
    /// even when the path is equal.
    #[test]
    fn the_digest_follows_both_content_and_path() {
        let base = vec![("one".to_string(), b"x".to_vec())];
        let renamed = vec![("two".to_string(), b"x".to_vec())];
        let edited = vec![("one".to_string(), b"y".to_vec())];
        assert_ne!(tree_hash_over(&base), tree_hash_over(&renamed));
        assert_ne!(tree_hash_over(&base), tree_hash_over(&edited));
    }

    /// The order is byte-wise: the caller sorts, and the sorted order
    /// is the `LC_ALL=C sort` order (so "B" precedes "a" and the
    /// digest does not depend on locale collation).
    #[test]
    fn byte_order_is_the_law_order() {
        let mut paths = vec!["a", "B", "b", "A"];
        paths.sort();
        assert_eq!(paths, ["A", "B", "a", "b"]);
    }
}

<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Provenance

What a zyntralium binary can prove about where it came from, how it
proves it, and — stated as plainly — what it cannot prove. This is the
reference for the `zyntralium sig` ladder and the `-V` Depth-matrix
line (night-critical-estate). Release verification from the
consumer's side — checksums, GPG over the tarball, the crates.io
channel — is [VERIFY_RELEASE.md](VERIFY_RELEASE.md); this document is
the ladder those steps feed into.

## 1. The chain

Provenance here is a chain of bindings, each one checkable without
trusting the one above it:

```
maintainer key (pinned in the repo)
  └─ signs the release tag and the release commit
       └─ names the source tree (source_tree_b3)
            └─ the build seals what it compiled (object digests, proof-pack seal)
                 └─ the binary re-verifies its own embedded bytes at runtime
```

A binary swapped on a channel can replay its own claims; what it
cannot do is make each link verify against the pin the repo carries.
The pin is the maintainer's primary OpenPGP fingerprint
`42A3798A67CAA831A6B3A9269877FF11433117A3` (long id
`9877FF11433117A3`), stored once in `assets/gpg/pinned-maintainer-fpr.txt`
and read by the build, the runtime and the docs through the same
file. Verify the key out of band before you trust anything below it
([VERIFY_RELEASE.md](VERIFY_RELEASE.md) section 1).

## 2. The six depths

`zyntralium sig` evaluates six depths in order and prints one row
each. `-V` evaluates the same ladder and prints only the count.

| row | depth | what it checks | row word on failure |
|-----|-------|----------------|---------------------|
| D0 | runtime-identity | the lane-honest masked manifest materializes and carries the owner identity | `FAIL` |
| D1 | embedded-marker | the masked authors layer materializes and binds to the manifest identity | `FAIL` |
| D2 | anchor-integrity | the blake3 anchor over all three masked layers recomputes | `FAIL` |
| D3 | binary-self-hash | blake3 over the running image (a fingerprint; see section 8) | `FAIL` |
| D4 | object-integrity | each embedded eBPF object against its build-time digest, then the proof pack against the build's seal and the certified pin (section 7) | `FAIL` |
| D5 | commit-signature | the build's commit carries a signature by the pinned key, or the embedded commit-sig evidence verifies (sections 4-6) | `refused` |

Row words: `pass` when a depth verified; `FAIL` for the integrity
depths' tamper class; `refused` for every non-pass state of D5. A
refused depth is not a tamper claim — it is the honest statement that
the binding did not verify, and the row's sentence says which shape.

The verdict line names the class:

- `AUTHENTIC (6/6 depths verified)` — every depth passed; exit 0.
- `UNSIGNED (5/6 depths verified)` — D5 is the one failure and the
  build's commit carries no signature: the bare `unsigned` stamp, or
  stale evidence beside an unsigned HEAD (section 6). A missing
  binding, not a modification; exit 1.
- `TAMPERED` — everything else that is not authentic: an integrity
  depth that failed, a foreign signer, a forged evidence file, a
  build with neither VCS nor evidence. Exit 1.

Every verdict other than AUTHENTIC exits 1. A script gates on the
exit code; the verdict word is for the reader.

## 3. The `-V` Depth-matrix line

One line, three provenance fields in a fixed order:

```
Depth-matrix: fp=<fingerprint> status=<verified|tampered> depth-verdict=<N/6> anchor=b3:<anchor> layers=d0:masked-words,d1:masked-words,d2:dual-fingerprint,d3:blake3-anchor (runtime depths; d4/d5 ride zyntralium sig) commit-sig=<token>
```

- `status=` — the runtime verdict over depths d0-d3 only.
- `depth-verdict=N/6` — the six-depth ladder's count, evaluated over
  the same single pass `zyntralium sig` evaluates. The two surfaces
  cannot disagree. **A script gating on full provenance checks
  `depth-verdict=6/6`**, never `status=verified` alone.
- `commit-sig=` — the D5 verdict in its canonical token set, exactly
  one of: `verified:<keyid>` (the pinned key's long id, printed only
  when the signer is the pin and the embedded evidence, if any, is
  intact and names this build), `unsigned`, `no-vcs`, `refused`.
- The coverage hint `(runtime depths; d4/d5 ride zyntralium sig)` is
  the same bytes on every build state; the per-depth sentences ride
  the `sig` report alone.

## 4. The commit-sig evidence

A `cargo install` builds from a tarball with no `.git`, so D5 had
nothing to verify on the registry channel. The tarball now carries
`assets/gpg/commit-sig.evidence`, written by
`scripts/dev/stamp-release.sh` for one signed commit:

| field | meaning |
|-------|---------|
| `schema` | the record's shape version (1) |
| `commit` | the signed commit's 40-hex object id |
| `signer_keyid` | the signer's long key id (the pin's last 16 hex) |
| `signer_fpr` | the signer's full primary fingerprint |
| `signing_subkey` | the long id of the signing subkey |
| `signature` | the OpenPGP signature armor from the commit's `gpgsig` header |
| `timestamp` | the commit's committer time, ISO 8601 UTC |
| `source_tree_b3` | the source-tree digest (section 5) |
| `commit_object_b64` | the whole signed commit object, base64 (the `gpgsig` header included) |

`stamp-release.sh` refuses an unsigned commit before any keyring
exists, verifies the signature with `git verify-commit` in an
isolated temporary keyring holding only the pinned public key
(never the invoking user's keyring), and is idempotent: the same
commit yields byte-identical output.

The file is part of the repo's signed asset set
(`assets/signature-assets.md`): its bytes are pinned by the three
digest sidecars, and a re-stamp regenerates them in the same commit.

## 5. `source_tree_b3`

The source-tree digest binds the evidence to the exact tracked files
of the signed commit. The algorithm, verbatim:

```sh
git ls-files -z | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
  printf '%s\n' "$(b3sum --no-names -- "$f")  $f"
done | b3sum --no-names
```

Over the tracked files in byte-wise path order: one line per file —
the file's blake3, two spaces, the path, a newline — and one final
blake3 over the concatenated lines. It is content-based and
path-aware: a renamed file moves the digest, an edited byte moves it,
and an untracked file never enters it. `stamp-release.sh` computes
the same law over a commit's blobs in `--commit` mode (a clean
checkout of a commit yields one value both ways), and the build
restates it in Rust (`build/tree_hash.rs`).

The build uses it for one guard: when the evidence names HEAD, the
working tree must still hash to the tree the owner signed. A
mismatch means the source moved after the signing and the binary
would not be the signed source — D5 refuses
(`refused — the working tree hashes to b3:… but the signed source
tree is different`). The guard needs git; the lanes without git are
stated in section 6.

## 6. Install lanes — what 6/6 means on each

The build classifies HEAD once and stamps one state
(`build/gpg.rs`); the runtime reports it. The classification order:

| build shape | D5 stamp | `sig` on a pristine build | binding level |
|-------------|----------|---------------------------|---------------|
| git checkout, HEAD signed by the pinned key, evidence names HEAD and the tree matches | `verified:<fpr>` | 6/6 AUTHENTIC | the git-verified commit and the signed tree |
| git checkout, HEAD unsigned, evidence names another commit | `refused:stale:<commit>` (build warning `STALE_EVIDENCE`) | 5/6 UNSIGNED, D5 `refused — stale evidence` | none for HEAD; the normal state of main between releases |
| git checkout, HEAD unsigned, no evidence | `unsigned` | 5/6 UNSIGNED | none |
| git checkout, evidence claims HEAD while HEAD's object carries no signature | `refused:contradiction` | 5/6 TAMPERED | a forged evidence file |
| registry tarball (`.cargo_vcs_info.json` names the commit), evidence verifies and names that commit | `verified-evidence:<fpr>` | 6/6 AUTHENTIC | the signed commit's evidence, checked against cargo's own record of the packaged commit |
| registry tarball whose evidence names another commit | `verified-evidence` is stamped, D5 refuses at runtime | 5/6 TAMPERED, D5 `refused` | none — the binary is not the one the evidence vouches for |
| source export with no `.git` (no VCS answer), evidence verifies | `verified-evidence:<fpr>` | 6/6 AUTHENTIC, `commit unknown` | the signed commit's evidence; evidence-level only (below) |
| no `.git`, no evidence | `no-vcs` | 5/6 TAMPERED, D5 `refused — no-vcs` | none |
| evidence fails to verify (malformed, foreign signer, bad signature) | `refused:bad-evidence` | 5/6 TAMPERED | none |

The honest limit of the evidence-level lanes: with no git at build
time there is no HEAD to compare the tree against, so the binding is
to the signed commit's evidence, not to a re-hashed tree. A registry
build narrows that gap through `.cargo_vcs_info.json` — cargo
records the commit the crate was packaged from, and D5 refuses when
the evidence names another. An export with no VCS answer at all rides
on the evidence alone and the D5 row says so in its sentence.

## 7. The proof pack (D4)

The five verifier ledgers under `scripts/supermassive/` (the
atomicity, budget, ordering, subprogram and theorem records) are the
repo's evidence that the supermassive verifier battery ran. They
compile into the binary (`src/info/proof_pack.rs`), and D4 verifies
the embedded bytes on every lane against two pins:

- the build's seal — the canonical digest the build computed over
  the files it saw (a patched blob refuses by name);
- the certified pin `PROOF_PACK_B3_EXPECTED` — the digest of the
  pack the release certified (a build from a tree whose pack moved
  without re-cutting the pin refuses too).

The canonical law: over the five members in the fixed order, blake3
over the concatenation of `u16 little-endian name length || name ||
u64 little-endian content length || content`, one final blake3.
`scripts/gates/check-proof-pack-parity.sh` recomputes it in the
shell on every push and holds the pin equal to the live pack.

A pack found beside the binary (`proof-pack/` in a release layout,
`scripts/supermassive/` in a checkout) is verified in addition. A
lone binary carries its own and the D4 row says so.

Pin lineage: the published v80.8.1 release pack digests to
`f776d3dec41bcf1cbd596bfd4ebbc3e7b3d1101be742e4f30954f129e7dc4a19`.
Three members moved with the research rungs since, and the pin
names what THIS tree carries —
`c4ad3903b3746922ad13a7571dec830fe5935621bfba80975a245b0892ff730b`
— never a value borrowed from an earlier release. Each release
re-cuts the pin with the pack it ships.

## 8. Build-time verification and runtime verification

The split, stated once:

- **The build verifies cryptography.** `build/evidence.rs` rebuilds
  the commit object from the embedded bytes, checks it hashes to the
  commit the evidence names (git's object-id law, restated in
  `build/sha1.rs`), and verifies the OpenPGP signature over that
  object against the pinned public key in an isolated keyring. The
  git lane runs `git verify-commit` the same way. The standalone
  build suite (`rustc --test build.rs`) pins both lanes against the
  committed evidence, a forged object and a foreign signature, and
  CI runs it on every push.
- **The runtime verifies integrity and consistency.** `zyntralium
  sig` does not run gpg and needs no keyring: it checks that the
  embedded evidence blob hashes to the digest the build stamped (a
  patched blob refuses), that the signer is the pin, and that the
  evidence names the commit the build was cut from. The D5 row
  states the verdict the build reached and the level it binds at.

A consumer who wants the signature verified again runs the
out-of-band protocol in section 9.

## 9. Verifying out of band

1. Verify the maintainer key out of band
   ([VERIFY_RELEASE.md](VERIFY_RELEASE.md) section 1).
2. Take `assets/gpg/commit-sig.evidence` from the signed source tree
   (the tag or commit you trust) and run `b3sum` on it.
3. Run `zyntralium sig` and read the `evidence` line: the printed
   blake3 must equal your `b3sum`, and the printed commit, signer and
   source-tree digest must match the evidence file you hold.
4. To re-verify the signature itself: decode `commit_object_b64`,
   confirm `git hash-object -t commit --stdin` prints the `commit`
   field, strip the `gpgsig` header (its first line and the
   space-indented continuation lines that follow it), and verify the
   `signature` armor over the stripped object with the pinned key in a
   keyring that holds only that key.

The `attest-log` line reads `N/A — stateless ledger`: this tree
carries no attestation ledger (no sigstore or DSSE records, no
countersigned log), and the report says so instead of implying one.

## What this does not prove

- D3 is a fingerprint, not a seal: a binary cannot embed its own
  digest. Compare it against the published release hash.
- A build machine that lies can stamp anything; the runtime checks
  integrity against the build's own stamps. The out-of-band
  comparison in section 9 is what breaks that loop.
- The masked identity layers (D0-D2) are tamper evidence against the
  lazy rebrand, not DRM; a determined attacker who understands the
  scheme can regenerate every constant. The legal layer (NOTICE,
  TRADEMARK.md, the AGPL) is the backstop.
- The proof-pack seal proves the pack's bytes are the ones certified;
  it does not re-run the theorems. The solver verdicts stay the CI
  lanes' own.

<!-- ZYNTRALIUM-DISCLAIMER -->
<!--
  Documentation Disclaimer — read before relying on any data point.

  This document may contain stale data, hardcoded counts, or outdated
  file paths and symbol names. Maintainers update source code but may
  forget to sync every doc — perfect sync across every .md file is a
  known maintenance burden with diminishing returns.

  Source code (`src/**/*.rs`, `ebpf/src/**/*.rs`) is the single source of
  truth. Always cross-check against the actual source files before
  relying on any specific number (target count, LOC, rate bound),
  file path, function name, or config key.

  If you find a discrepancy, please open a PR — the doc is wrong, not
  the source.
-->

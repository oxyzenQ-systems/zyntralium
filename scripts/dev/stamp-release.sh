#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.
#
# stamp-release.sh — write assets/gpg/commit-sig.evidence for a SIGNED
# commit (night-critical-estate, the pre-release provenance maturity).
#
# The evidence file is the commit-signature proof a crates.io install
# carries: a registry tarball has no .git, so the D5 depth of
# `zyntralium sig` cannot verify HEAD at build time — it verifies THIS
# file instead (build/evidence.rs rebuilds the signed commit object
# from the embedded bytes, checks it hashes to the claimed sha, and
# verifies the signature against the repo's pinned public key in an
# isolated keyring). The file names one commit; it never claims
# anything about any other commit.
#
#   ./scripts/dev/stamp-release.sh              # stamp HEAD (the release flow)
#   ./scripts/dev/stamp-release.sh --commit SHA # stamp a signed commit
#                                               # (evidence recovery from a
#                                               # signed release commit)
#
# Laws, every one enforced here:
#   - NEVER stamp an unsigned commit: a HEAD without a gpgsig header
#     refuses before any keyring exists; a signature the pinned key
#     does not verify refuses too.
#   - The signature is verified in an ISOLATED keyring holding ONLY
#     the pinned public key — never the invoking user's keyring.
#   - Idempotent: the same commit yields byte-identical output (every
#     field derives from the commit object or the tracked content).
#   - Requires only git, gpg, b3sum (plus POSIX shell utilities).
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
PINNED_KEY_FILE="${ROOT}/assets/gpg/maintainer-9877FF11433117A3.asc"
PINNED_FPR_FILE="${ROOT}/assets/gpg/pinned-maintainer-fpr.txt"
OUT="${ROOT}/assets/gpg/commit-sig.evidence"

TARGET="HEAD"
if [[ "${1:-}" == "--commit" ]]; then
  [[ $# -eq 2 ]] || { echo "usage: $0 [--commit SHA]" >&2; exit 2; }
  TARGET="$2"
elif [[ $# -ne 0 ]]; then
  echo "usage: $0 [--commit SHA]" >&2
  exit 2
fi

for tool in git gpg b3sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "stamp-release: '$tool' is required (git, gpg, b3sum — nothing else)" >&2
    exit 3
  }
done
[[ -f "$PINNED_KEY_FILE" && -f "$PINNED_FPR_FILE" ]] || {
  echo "stamp-release: the pinned key assets are missing under assets/gpg/" >&2
  exit 3
}
PINNED_FPR="$(tr -d '[:space:]' < "$PINNED_FPR_FILE")"
TAB=$'\t'

SHA="$(git rev-parse --verify "${TARGET}^{commit}" 2>/dev/null)" || {
  echo "stamp-release: '${TARGET}' is not a commit" >&2
  exit 2
}

# Law 1: an unsigned commit refuses before any keyring exists.
git cat-file commit "$SHA" | grep -q '^gpgsig ' || {
  echo "stamp-release: REFUSED — commit ${SHA} carries NO GPG signature;" >&2
  echo "stamp-release: sign the release commit with the pinned maintainer key first." >&2
  exit 1
}

# Law 2: verify in an isolated keyring that holds ONLY the pinned key.
GNUPGHOME="$(mktemp -d "${TMPDIR:-/tmp}/zyntralium-stamp-XXXXXX")"
chmod 700 "$GNUPGHOME"
trap 'rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --import "$PINNED_KEY_FILE" 2>/dev/null
STATUS="$(git verify-commit --raw "$SHA" 2>&1)" || {
  echo "stamp-release: REFUSED — commit ${SHA}'s signature did not verify against the pinned key:" >&2
  echo "$STATUS" | grep '^\[GNUPG:\]' >&2 || true
  exit 1
}
VALIDSIG="$(printf '%s\n' "$STATUS" | grep '^\[GNUPG:\] VALIDSIG ' | head -n 1)"
[[ -n "$VALIDSIG" ]] || { echo "stamp-release: REFUSED — no VALIDSIG line" >&2; exit 1; }
# VALIDSIG <signing-fpr> <date> <ts> <expire> <version> <reserved> <pubkey-algo> <hash-algo> <sig-class> <primary-fpr>
SIGNING_FPR="$(printf '%s\n' "$VALIDSIG" | awk '{print $3}')"
PRIMARY_FPR="$(printf '%s\n' "$VALIDSIG" | awk '{print $NF}')"
[[ "$PRIMARY_FPR" == "$PINNED_FPR" ]] || {
  echo "stamp-release: REFUSED — signed by ${PRIMARY_FPR}, NOT the pinned key ${PINNED_FPR}" >&2
  exit 1
}
SIGNER_KEYID="${PRIMARY_FPR: -16}"
SIGNING_SUBKEY="${SIGNING_FPR: -16}"

# The signature armor: the gpgsig header's logical line, continuation
# lines de-indented (git indents every armored line after the first
# with one space).
SIGNATURE="$(git cat-file commit "$SHA" | awk '
  /^gpgsig / { in_sig = 1; sub(/^gpgsig /, ""); print; next }
  in_sig && /^ / { sub(/^ /, ""); print; next }
  in_sig { exit }
')"
[[ "${SIGNATURE}" == *"BEGIN PGP SIGNATURE"* ]] || {
  echo "stamp-release: the gpgsig header did not decode to an armored signature" >&2
  exit 1
}

# The whole signed commit object (the gpgsig header included): the
# build lane rebuilds it and checks it hashes to the claimed sha, so
# any edit of the evidence bytes changes the sha and refuses.
COMMIT_OBJECT_B64="$(git cat-file commit "$SHA" | base64 | tr -d '\n')"

# The committer timestamp as ISO 8601 UTC (git's own formatter: no
# `date` dialect dependency).
TIMESTAMP="$(TZ=UTC git show -s --format=%cd --date=format-local:'%Y-%m-%dT%H:%M:%SZ' "$SHA")"

# source_tree_b3 — blake3 over the sorted "hash two-spaces path" lines
# of every tracked file (docs/PROVENANCE.md states the algorithm
# verbatim). HEAD stamps the working tree's tracked files; --commit
# stamps that commit's blobs. A clean checkout of a commit yields the
# same digest both ways.
if [[ "$TARGET" == "HEAD" ]]; then
  SOURCE_TREE_B3="$(
    git ls-files -z | LC_ALL=C sort -z |
      while IFS= read -r -d '' f; do
        printf '%s\n' "$(b3sum --no-names -- "$f")  $f"
      done | b3sum --no-names
  )"
else
  SOURCE_TREE_B3="$(
    git ls-tree -r -z "$SHA" |
      while IFS= read -r -d '' entry; do
        meta="${entry%%"$TAB"*}"; path="${entry#*"$TAB"}"
        read -r _mode type blob <<< "$meta"
        [[ "$type" == "blob" ]] || { echo "stamp-release: non-blob entry '${path}' (${type}) — the tree hash law covers blobs only" >&2; exit 1; }
        printf '%s\t%s\n' "$path" "$blob"
      done | LC_ALL=C sort |
      while IFS="$TAB" read -r path blob; do
        printf '%s\n' "$(git cat-file blob "$blob" | b3sum --no-names)  $path"
      done | b3sum --no-names
  )"
fi
[[ "$(printf '%s' "$SOURCE_TREE_B3" | wc -c)" -eq 64 ]] || {
  echo "stamp-release: source_tree_b3 is not a 64-hex digest" >&2
  exit 1
}

# JSON, hand-emitted with a fixed field order and no dependency beyond
# the shell (the values are hex, base64, ISO time, and an armor whose
# only escape need is the newline).
SIGNATURE_JSON="$(printf '%s\n' "$SIGNATURE" | sed ':a;N;$!ba;s/\n/\\n/g')"
{
  printf '{\n'
  printf '  "schema": 1,\n'
  printf '  "commit": "%s",\n' "$SHA"
  printf '  "signer_keyid": "%s",\n' "$SIGNER_KEYID"
  printf '  "signer_fpr": "%s",\n' "$PRIMARY_FPR"
  printf '  "signing_subkey": "%s",\n' "$SIGNING_SUBKEY"
  printf '  "signature": "%s",\n' "$SIGNATURE_JSON"
  printf '  "timestamp": "%s",\n' "$TIMESTAMP"
  printf '  "source_tree_b3": "%s",\n' "$SOURCE_TREE_B3"
  printf '  "commit_object_b64": "%s"\n' "$COMMIT_OBJECT_B64"
  printf '}\n'
} >"$OUT"

echo "stamp-release: wrote ${OUT#"${ROOT}/"} for commit ${SHA} (signer ${SIGNER_KEYID}, tree b3:${SOURCE_TREE_B3})"

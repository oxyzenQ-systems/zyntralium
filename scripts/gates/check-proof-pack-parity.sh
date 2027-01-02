#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.
#
# ZYNTRALIUM PROOF-PACK PARITY CHECK (night-critical-estate)
#
# The binary embeds the proof pack (src/info/proof_pack.rs compiles the
# five scripts/supermassive/ JSONs in with include_bytes!) and the D4
# depth verifies the embedded bytes against two pins: the build's own
# seal (ZYNTRALIUM_PROOF_PACK, whatever files the build saw) and the
# certified pin PROOF_PACK_B3_EXPECTED (a hand-cut const). The build
# seal follows the tree; the certified pin is the one that can lag —
# a ledger edited and committed without re-cutting the pin builds a
# binary whose own sig refuses it. This gate owns that pin, so the
# refusal fires at the commit, never at a user's install:
#
#   1. Every pack member is git-tracked. An untracked member builds
#      locally and fails a clean checkout (the phantom-pin shape the
#      prebuilt parity gate guards on its own lane).
#   2. The certified pin equals the canonical digest of the live
#      pack — the law build/proof_pack.rs states (u16 little-endian
#      name length || name || u64 little-endian content length ||
#      content, five members in the fixed order, one final blake3),
#      recomputed here in the shell with the reference b3sum,
#      independent of the Rust reader that consumes the pin.
#   3. The commit-sig evidence (assets/gpg/commit-sig.evidence) is
#      well-formed and self-consistent: the required fields, the
#      signer is the pinned key's long id, the signature armor is
#      present, and the embedded commit object hashes — git's own
#      object id, computed by git itself — to the commit the evidence
#      names. The OpenPGP verification is NOT re-run here: it is the
#      build's own lane (build/evidence.rs, executed on every build
#      and pinned by the standalone build suite in CI), and this gate
#      never imports a keyring.
#
# Deliberately NOT checked: that the evidence names HEAD. A
# development tree sits past the signed release by design; the build
# names that state (STALE_EVIDENCE, the D5 refusal) and the release
# flow re-stamps (scripts/dev/stamp-release.sh).
#
# Usage: bash scripts/gates/check-proof-pack-parity.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# The install locations are not on PATH in every invocation context
# (the pre-commit hook runs non-login shells): the bootstrap installs
# b3sum into ~/.cargo/bin, so prepend the known homes before probing.
for bin_dir in "${HOME}/.cargo/bin" "${HOME}/.local/bin"; do
	[ -d "${bin_dir}" ] && PATH="${bin_dir}:${PATH}"
done
export PATH

PACK_DIR="scripts/supermassive"
PIN_FILE="src/info/proof_pack.rs"
EVIDENCE="assets/gpg/commit-sig.evidence"
PIN_FPR_FILE="assets/gpg/pinned-maintainer-fpr.txt"
MEMBERS=(
	"verifier-atomic-shape.json"
	"verifier-budget-ledger.json"
	"verifier-ordering-shape.json"
	"verifier-subprogram-shape.json"
	"verifier-theorem-ledger.json"
)
FAILED=0

# The digest tool probe (fail closed, the fix named): the pin this
# gate recomputes is a blake3, so without the reference b3sum the
# verdict cannot even exist.
if ! b3sum --version >/dev/null 2>&1; then
	echo "FAIL: the digest tool b3sum is not on PATH — the certified pin is a blake3 (night-critical-estate)." >&2
	echo "      One command: ./scripts/dev/bootstrap-ebpf.sh (installs the toolchain pair plus the pinned b3sum)" >&2
	exit 1
fi

fail() {
	echo "FAIL: $*"
	FAILED=$((FAILED + 1))
}

pass() {
	echo "PASS: $*"
}

# ── Row 1: every member is tracked ─────────────────────────────────────────
for member in "${MEMBERS[@]}"; do
	if git ls-files --error-unmatch "${PACK_DIR}/${member}" >/dev/null 2>&1; then
		pass "tracked: ${PACK_DIR}/${member}"
	else
		fail "${PACK_DIR}/${member} is not git-tracked — the embedded pack would build locally and fail a clean checkout"
	fi
done

# ── Row 2: the certified pin equals the live pack's canonical digest ──────
#
# The framing is the law's, byte for byte: u16 LE name length, the
# name, u64 LE content length, the content — five members in the
# fixed order, one final blake3. Octal printf escapes emit the raw
# length bytes (coreutils only; no python, no jq).
frame_member() {
	local name="$1" file="$2" length i value
	length="${#name}"
	printf '%b' "$(printf '\\%03o\\%03o' $((length % 256)) $((length / 256)))"
	printf '%s' "${name}"
	value="$(wc -c < "${file}")"
	i=0
	while [ "${i}" -lt 8 ]; do
		printf '%b' "$(printf '\\%03o' $((value % 256)))"
		value=$((value / 256))
		i=$((i + 1))
	done
	cat "${file}"
}

live_digest="$(
	for member in "${MEMBERS[@]}"; do
		frame_member "${member}" "${PACK_DIR}/${member}"
	done | b3sum --no-names
)"
if [ "$(printf '%s' "${live_digest}" | wc -c)" -ne 64 ]; then
	fail "the live pack's canonical digest is not a 64-hex value (got: ${live_digest})"
fi
pinned_digest="$(grep -A1 'pub(crate) const PROOF_PACK_B3_EXPECTED' "${PIN_FILE}" |
	grep -o '"[0-9a-f]\{64\}"' | tr -d '"')"
if [ -z "${pinned_digest}" ]; then
	fail "PROOF_PACK_B3_EXPECTED not found in ${PIN_FILE} (a 64-hex const)"
elif [ "${pinned_digest}" = "${live_digest}" ]; then
	pass "the certified pin equals the live pack's canonical digest (b3:${live_digest})"
else
	fail "the certified pin is stale: PROOF_PACK_B3_EXPECTED=${pinned_digest} but the live pack digests to ${live_digest}"
	echo "      A pack member moved without re-cutting the pin. Re-cut it in"
	echo "      ${PIN_FILE} (PROOF_PACK_B3_EXPECTED) in the same commit as the"
	echo "      pack change — a build from this tree would refuse its own pack."
fi

# ── Row 3: the commit-sig evidence is self-consistent ──────────────────────
if [ ! -f "${EVIDENCE}" ]; then
	fail "${EVIDENCE} is missing — a registry build's D5 depth has nothing to verify"
else
	# The file is hand-emitted by scripts/dev/stamp-release.sh with one
	# simple field per line (the signature and the object ride their
	# own lines), so a line-anchored sed reads each field exactly.
	field() {
		# printable ASCII including the space (the OpenPGP armor's
		# "BEGIN PGP SIGNATURE" carries them), one line per field
		sed -n "s/^  \"${1}\": \"\\([ -~]*\\)\",\{0,1\}\$/\\1/p" "${EVIDENCE}" | head -n 1
	}
	evidence_commit="$(field commit)"
	evidence_keyid="$(field signer_keyid)"
	evidence_signature="$(field signature)"
	evidence_object="$(field commit_object_b64)"
	pinned_keyid="$(tr -d '[:space:]' < "${PIN_FPR_FILE}" | tail -c 17)"
	pinned_keyid="${pinned_keyid: -16}"

	if [ "$(printf '%s' "${evidence_commit}" | wc -c)" -eq 40 ] &&
		printf '%s' "${evidence_commit}" | grep -Eq '^[0-9a-f]{40}$'; then
		pass "the evidence names a 40-hex commit (${evidence_commit})"
	else
		fail "the evidence's commit field is not a 40-hex object id (got: '${evidence_commit}')"
	fi
	if [ "${evidence_keyid}" = "${pinned_keyid}" ]; then
		pass "the evidence's signer is the pinned key's long id (${pinned_keyid})"
	else
		fail "the evidence names signer '${evidence_keyid}' — not the pinned key ${pinned_keyid}"
	fi
	case "${evidence_signature}" in
	*"BEGIN PGP SIGNATURE"*) pass "the evidence carries an OpenPGP signature" ;;
	*) fail "the evidence's signature field carries no OpenPGP armor" ;;
	esac
	if [ -n "${evidence_object}" ]; then
		# git's own object id over the rebuilt commit object — the same
		# law build/sha1.rs restates, computed here by git itself.
		rebuilt_id="$(printf '%s' "${evidence_object}" | base64 -d | git hash-object -t commit --stdin)"
		if [ "${rebuilt_id}" = "${evidence_commit}" ]; then
			pass "the embedded commit object hashes to the commit the evidence names"
		else
			fail "the embedded commit object hashes to ${rebuilt_id} but the evidence names ${evidence_commit} — a forged or edited evidence file"
		fi
	else
		fail "the evidence carries no commit_object_b64 field"
	fi
fi

# ── The verdict ────────────────────────────────────────────────────────────
echo ""
if [ "${FAILED}" -eq 0 ]; then
	echo "OK: the certified pin and the commit-sig evidence match the tracked bytes"
	exit 0
else
	echo "FAILED: ${FAILED} proof-pack parity check(s) failed"
	exit 1
fi

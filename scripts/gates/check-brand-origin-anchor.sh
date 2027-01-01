#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.
#
# ZYNTRALIUM BRAND-ORIGIN ANCHOR GATE (night-anchor-1)
#
# The drift class this gate closes: BRAND_ORIGIN.md is the
# Bitcoin-anchored brand declaration — the receipt
# (BRAND_ORIGIN.md.ots, block 980558) and the sidecar
# (BRAND_ORIGIN.md.sha256sum) pin its exact bytes, and the file's
# own law freezes them ("any edit changes the digest and orphans
# the anchor; the document is corrected by a new dated record
# beside it, never by rewriting the anchored bytes"). On
# 2027-01-01 the year sweep (night-cybermaster-4) rewrote one
# header line in the anchored bytes anyway: the sidecar and the
# receipt kept pointing at the old digest, `sha256sum -c` and
# `ots verify` both went red, and nothing failed the push — no
# gate ran the sidecar, the exact night-art-master-1 class ("the
# protocol doc-only, the drift class one quiet commit away")
# proven live this time. The bytes were restored to the anchored
# digest the same night; this seat is the wall that keeps them
# there.
#
# What it enforces (coreutils only — the ots binary is an
# owner-console protocol, never a CI dependency):
#   - BRAND_ORIGIN.md hashes to the sidecar's pinned digest
#     (`sha256sum -c`, the one command the declaration itself
#     documents); a mismatch means the anchored bytes were edited
#     again — the FAIL names the law, not a re-pin recipe:
#     re-pointing the sidecar at drifted bytes would delete the
#     drift detector this gate exists to be.
#   - the receipt BRAND_ORIGIN.md.ots and the sidecar exist by
#     name — an anchor lane missing its files fails before the
#     digest is ever compared.
#
# Usage: bash scripts/gates/check-brand-origin-anchor.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

for f in BRAND_ORIGIN.md BRAND_ORIGIN.md.ots BRAND_ORIGIN.md.sha256sum; do
	if [ ! -f "$f" ]; then
		echo "BRAND-ORIGIN-ANCHOR FAIL: the anchor set is incomplete — $f is missing"
		echo "  the Bitcoin-anchored declaration travels with its receipt and sidecar"
		exit 1
	fi
done

if out="$(sha256sum -c BRAND_ORIGIN.md.sha256sum 2>&1)"; then
	echo "OK: BRAND_ORIGIN.md matches its pinned digest — the anchored bytes are intact"
else
	echo "BRAND-ORIGIN-ANCHOR FAIL: the anchored declaration drifted off its pin"
	printf '%s\n' "  ${out//$'\n'/$'\n  '}"
	echo "  the sidecar pins the bytes the Bitcoin receipt (block 980558) commits"
	echo "  to; the file's own law freezes them — the correction is a new dated"
	echo "  record beside the file (docs/audits/), never a rewrite of these"
	echo "  bytes and never a sidecar re-pin over drift"
	exit 1
fi

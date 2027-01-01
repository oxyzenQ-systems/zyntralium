<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# NIGHT_ANCHOR_1 — the BRAND_ORIGIN.md anchor orphan, found and healed (2027-01-01)

The owner's evening console pass exposed it: `ots --no-bitcoin verify
BRAND_ORIGIN.md.ots` answered `File does not match original!` on a tree
the owner had just pushed. The session seat reproduced it verbatim on
the same bytes, ran the archaeology, healed the drift, and armed the
gate the incident proved missing. Every claim below was re-derived in
this session, not remembered.

## The finding, established instrument by instrument

- **The sidecar fails**: `sha256sum -c BRAND_ORIGIN.md.sha256sum` on
  HEAD's BRAND_ORIGIN.md answers `FAILED` — the sidecar pins
  `10e59f83...99abba`, the tracked file hashes `b7fbeaec...5609f`.
- **The receipt agrees with the sidecar, not the file**: the raw
  `BRAND_ORIGIN.md.ots` bytes contain the pinned digest `10e59f83...`
  (binary search, confirmed), and `ots --no-bitcoin verify` fails at
  the digest comparison — `File does not match original!` — before any
  attestation lane is ever consulted.
- **The archaeology**: BRAND_ORIGIN.md has exactly two commits in
  history — its birth at the rebrand (`b910718`) and the year sweep
  (`0d09ad6`, night-cybermaster-4, 2027-01-01 01:19). The birth
  bytes hash to the anchored digest `10e59f83...` (as does the sweep's
  parent); the sweep's diff rewrites exactly one line of the anchored
  file — the SPDX header year, `2025-2026` to `2025-2027` — which moves
  the file to `b7fbeaec...` and orphans both the sidecar and the
  Bitcoin receipt in one quiet commit. The sweep session re-pinned the
  IP-EVIDENCE manifests for its header edits inside the vault, and
  updated the header gate's expected line — but BRAND_ORIGIN.md's own
  sidecar and receipt were invisible to it, because no gate ran them.
- **The gate gap is the incident's twin**: gate-keepers was fully green
  on the drifted tree — the drift class night-art-master-1 recorded
  ("the protocol doc-only, the drift class one quiet commit away")
  shipped for real this time, on origin/main.

## The heal, executed under the file's own law

The declaration's law prescribes the answer itself: "any edit to
BRAND_ORIGIN.md changes its digest and orphans the anchor; the
document is corrected by a new dated record beside it, never by
rewriting the anchored bytes." The sweep's rewrite was the violation;
the heal is compliance:

- **The anchored bytes are restored** — BRAND_ORIGIN.md is
  byte-identical to its birth state again (`sha256sum` back at the
  pinned `10e59f83...`), the sidecar answers `OK`, and `ots
  --no-bitcoin verify` passes the digest lane it failed on (the
  receipt now covers the tracked bytes again; the full Bitcoin
  attestation remains the owner-console protocol it always was).
  The file keeps its as-anchored `2025-2026` header year — the one
  byte-frozen file in an estate whose every living sibling speaks
  2025-2027, which is exactly what "provenance is time plus bytes"
  means: the anchored record is a point in time, not a living doc.
- **The header gate carves the anchored file out**
  (scripts/gates/check-headers.sh now excludes BRAND_ORIGIN.md beside
  the CHANGELOG frozen-record precedent) — a frozen-anchor file must
  not be told to edit its bytes; the freeze and the header sweep
  cannot both be laws for the same file, and the anchor's law is the
  older one.
- **The freeze is now enforced**: gate-keepers section 29
  (scripts/gates/check-brand-origin-anchor.sh) runs the sidecar's one
  coreutils command on every wholesale pass and CI lane, plus the
  anchor-set existence check. Its negative battery is proven in this
  session: a planted drift reds the gate (exit 1, the diagnosis
  naming the law), the restored bytes green it (exit 0). A sweep that
  rewrites the anchored bytes can never ship silently again.

## The honest residuals

- **The full `ots verify` with a Bitcoin source stays an
  owner-console act** (the same division signature-assets.md draws
  for its detached `.asc`): the gate enforces the digest lane with
  coreutils only — the receipt's attestation lanes are verified where
  the Bitcoin source lives. The owner's own `ots upgrade` run this
  evening reported the receipt complete; the receipt's pending
  calendar attestations ride beside the confirmed block-980558 one by
  design, as the declaration documents.
- **The alternative recovery stays recorded for the owner**: if the
  owner ever prefers the swept 2025-2027 header in the anchored file,
  the honest path is a NEW anchor over those bytes (a fresh `ots
  stamp` at the owner's console plus a re-pinned sidecar, one
  commit naming the bytes change) — never a silent edit under the
  standing receipt. This session restored the standing receipt's own
  bytes instead, which is the only heal that needs no owner tooling.
- The receipt, sidecar, and restored declaration all ride one
  commit, the correction record riding the same history — the
  orphaning sweep commit stays in history untouched, as the archive
  law requires.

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

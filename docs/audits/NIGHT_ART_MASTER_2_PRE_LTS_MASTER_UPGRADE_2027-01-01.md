<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# NIGHT_ART_MASTER_2 — the pre-LTS master upgrade (2027-01-01)

The owner picked new artwork for the project logo ahead of the LTS
release ("sebelum landed lts rilis"), and this record is the dated
entry the anchored brand-origin law requires: `BRAND_ORIGIN.md` is
Bitcoin-anchored (block 980558) and immutable by its own law —
"the document is corrected by a new dated record beside it, never by
rewriting the anchored bytes" — so the upgrade event lives here, not
as an edit to the anchored declaration. The anchor keeps proving the
declaration existed when it did; this record proves what the estate
did next.

## The event

- **The picked master** — a 1254x1254 8-bit RGB PNG, byte-picked by
  the owner, the same ship shape the 2026 master carried.
- **The corner pass** — the `assets/tools.md` roundrectangle recipe,
  verbatim geometry: 68 px corner radius on the 1254x1254 master,
  the same recipe executed at the 2026-11-28 logo pass. The seat
  that ran it composed the identical mask as a 4x-supersampled
  rounded rectangle (no ImageMagick on that machine), the same
  CopyOpacity result the tools.md `magick` command produces.
- **The tracked swap** — `assets/zyntralium-original-logo-2026.png`
  and its detached `.asc` retired to git history; the new master
  tracks as `assets/zyntralium-original-logo-2027.png` (the
  year-matched path, 1,281,722 bytes, blake3
  `8eefe7f1fb89ce09110cf8d9e9759c0eff1c5de5fa6fac14a74196146b218f19`).
  The active `assets/` set carries only the master — the archive law
  (BRANDING.md 4.3): superseded artwork is a commit, not a file.

## The verification the seat actually ran

- Corner geometry probed on the composited PNG: the four extreme
  corners read alpha 0, the arc-crossing diagonal shows the
  anti-aliased transition band where the radius predicts it
  (~19.9 px on the origin diagonal for r=68), image centers and
  straight edges read alpha 255, and the fully-transparent pixel
  count matches four quarter-circles of radius 68 within the
  anti-aliasing margin.
- The three evidence sidecars re-extended in the same commit with
  the documented commands (`signature-assets.md` extend section):
  the five-path signed set with the 2027 logo row, every digest
  recomputed over the tracked bytes.
- The wholesale gate re-run green after the swap (the
  signature-asset lane, the magic-byte sweep, name-case,
  permissions) — the enforcement seats, not just the arithmetic.

## The honest residuals

- **The detached signature lane reads pending by design**: the
  2026 `.asc` covered the exact 2026 bytes and retired with its
  master; the owner cuts the fresh signature over the 2027 master
  at their own console after pulling this commit (the same
  `gpg --local-user ... --armor --detach-sign` command
  `signature-assets.md` documents). Until that lands, the three
  sidecar lanes are the complete enforced proof in the tree.
- **The vault boundary is the owner's governance call**: the
  IP-EVIDENCE vault stays frozen at the twelve 2026-era artwork
  states; whether the 2027 master enters the vault (a new
  design-iteration row, a selected-master copy, the conversion
  record) is an owner act this session did not perform — the
  vault's own manifests stay pinned to the frozen states either
  way.
- BRANDING.md 4.3 carries policy version 1.1 for this event; the
  permanence law re-baselines on the 2027 master from the LTS
  release onward.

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

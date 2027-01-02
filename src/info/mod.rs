// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! zyntralium package information constants and the version report.
///
/// Build metadata is embedded at compile time using env! macros.
/// For custom builds, set these via cargo build flags or build.rs.
///
/// night-improve-66: the build-facts lane — the canonical label
/// chain (build_target/build_string/build_label), the git-sha and
/// build-time stamps, and the doctor's BUILD block ([`BuildInfo`])
/// — lives in the [`build`] sibling (the theme.rs → terminal_bg.rs
/// split precedent: this file rode the 600-line law's ceiling the
/// moment the BUILD block joined). The version report consumes
/// that lane through the re-exports below; the capability doctor
/// serializes [`BuildInfo`] directly.
mod build;
// night-critical-estate: the embedded commit-sig evidence — the
// registry-build lane of the D5 depth (the build verifies the signed
// commit object against the pinned key without git; this module
// embeds the verified bytes and their fields and checks the blob's
// integrity at runtime). The build-time twin lives in build/evidence.rs.
mod commit_evidence;
// night-frontier-Z21 (the proof-carrying release): the runtime side
// of the proof pack's digest seal — resolves the pack (embedded on
// every lane, then the release layout, then the checkout),
// recomputes the canonical digest, and hands the sig ladder's
// object-integrity depth its proof-pack verdict. The build-time twin
// lives in build/proof_pack.rs.
mod proof_pack;
// night-critical-estate: the six-depth ladder, evaluated once and
// rendered twice (`zyntralium sig` renders every row; the `-V`
// report renders the count and the d5 token). pub(crate): the sig
// report re-exports its surface for the report's own tests, and the
// D5 policy it reads lives in commands/sig_commit_sig.rs.
pub(crate) mod sig_ladder;
mod signature;

pub use build::BuildInfo;
pub use build::VERSION;
pub(crate) use build::{build_hash, build_label, build_time, vcs_commit_sig};
// night-critical-estate: the sig report's evidence line and the D5
// policy's integrity check read the embedded evidence through these
// re-exports (one import point per the tree's visibility discipline).
pub(crate) use commit_evidence::{
    commit_evidence_b3, commit_evidence_commit, commit_evidence_intact, commit_evidence_present,
    commit_evidence_signer_keyid, commit_evidence_source_tree_b3, commit_evidence_timestamp,
};
// night-frontier-Z21: the sig ladder's D4 row consumes the pack
// verdict through this one re-export (the tree's visibility
// discipline: one import point per module family).
pub(crate) use proof_pack::proof_pack_verdict;
// night-frontier-Z21: the test tier's recompute bridge (the tamper
// witness in sig_report's tests rides the SAME law, one home). The
// cfg(test) gate keeps the bin build's -D warnings clean: the law
// functions' own home stays info/proof_pack.rs either way.
#[cfg(test)]
pub(crate) use proof_pack::{candidate_pack_dirs, canonical_pack_digest, verify_pack_digest};
pub(crate) use signature::{ProvenanceView, identity_of, manifest_fingerprint, provenance_view};
// The materialized identity core feeds only the ebpf-gated engraving
// footer (status stamp + eagle-eyes engraving) — a dormant build
// renders no footer, so the accessor's re-export rides the same gate
// or the dormant lane fails -D warnings on the dead surface.
#[cfg(feature = "ebpf")]
pub(crate) use signature::materialized_identity_core;

pub const NAME: &str = "zyntralium";
pub const REPOSITORY: &str = "https://github.com/oxyzenQ-systems/zyntralium";
pub const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

/// The `License:` line as ONE contiguous literal (NIGHT-blade-4).
///
/// release.yml's AVX-512 (v4) legs verify the artifact WITHOUT
/// executing it — the runner may lack the baseline, so `strings`
/// must find "License: AGPL-3.0-only" as contiguous bytes in the
/// rodata. A format! inline capture (`{LICENSE}`) splits the line:
/// the template keeps "License: " and the bare id "AGPL-3.0-only"
/// lands elsewhere in rodata, and the strings probe failed on both
/// v4 legs (the v11.0.0-beta.2 release incident). This const IS the
/// whole line, so the bytes stay contiguous by construction; the
/// unit tests below pin the exact bytes the pipeline greps. (The
/// pre-blade-4 `pub const LICENSE` — the bare id, consumed only by
/// the old inline capture — was removed with the capture: zero
/// call sites left, the dependency-audit discipline.)
/// The dual-license disclosure (night-ux-orion-2): the SPDX OR
/// expression, byte-identical with the estate reference's -V line.
/// The release pipeline's strings probe (release.yml's AVX-512
/// legs) greps the FULL dual literal — night-cafe-4 upgraded the
/// probe from the AGPL prefix so the release gate verifies the
/// disclosure itself, not a prefix a lost "OR Commercial" would
/// still satisfy — and the full line stays contiguous by this
/// const's construction.
const LICENSE_LINE: &str = "License: AGPL-3.0-only OR LicenseRef-Commercial";

// The `Signature:` line source (night-signature-advanced-1): the
// lane-honest manifest is NO LONGER a plaintext literal — the former
// `SIGNATURE_LINE` / `SIGNATURE_DORMANT_LINE` consts carried the
// ownership claim as greppable bytes (strings(1) or rg over the
// artifact found "Official Build by rezky_nightky (oxyzenQ)" and
// handed a thief the mark on a plate, the night-signature-1 gap the
// owner named). The manifest now materializes at runtime from the
// masked layers in [`signature`] — at rest the artifact carries only
// opaque integers, and the release pipeline's strings probe verifies
// the ABSENCE of the identity (the negative probe) instead of its
// presence. The claims discipline (QA.md) is unchanged: the manifest
// this report displays is the lane-honest one, chosen by the same
// stamp law [`ebpf_lane`] documents, and the "License:" line keeps
// its NIGHT-blade-4 contiguous-literal discipline — that line claims
// no identity, so it stays plaintext for the AVX-512 legs.
//
// The Depth-matrix line (night-signature-advanced-1, the owner's
// green mark): the masked scheme's status surface, rendered from the
// same single provenance pass — `fp=<fingerprint>` (the active
// manifest's FNV-1a 64, dual-layer with the authors digest),
// `status=verified|tampered`, `anchor=b3:<blake3>` (the 256-bit seal
// over all three masked layers), and the four storage-layer tokens.
// The line is the one body line the owner marked for color — the
// estate's status green (#50FA7B, the hacker-green tier) — while the
// rest of the body stays plain per the estate-parity law below.

/// The eBPF object lane this binary was built through (NIGHT-ask-2),
/// stamped by build.rs as `ZYNTRALIUM_EBPF_LANE`:
///
/// - `source-built` — a git checkout: the objects were cross-compiled
///   from the local ebpf/ tree by the nested nightly build (the
///   source-built contract; a tree that HAS the sources builds the
///   sources).
/// - `registry-prebuilt` — a crates.io source extract: cargo's
///   package walk cannot carry the detached ebpf/ workspace (nested
///   packages are auto-excluded), so build.rs staged the
///   manifest-pinned objects from ebpf-prebuilt/.
/// - `release-prebuilt` — a release build explicitly staged the same
///   manifest-pinned objects as the registry channel.
/// - `dormant (not compiled)` — a `--no-default-features` build: the
///   eBPF surfaces answer their honest refusal.
///
/// The fallback matches the dormant stamp: every path that compiles
/// eBPF code sets the env explicitly, so the fallback only guards a
/// build script that crashed before stamping (which fails the build
/// anyway) — it can never mislabel a full build as dormant.
///
/// NIGHT-dinner-3: `pub(crate)` — the capability doctor reports this
/// stamp alongside its full-life/half-life verdict, so a downloaded
/// binary answers "which build path am I?" in one place.
/// NIGHT-dinner-4: that report is now the ONLY lane surface — the
/// version report no longer prints an `eBPF objects:` line; it picks
/// its lane-honest Signature line through [`signature_line`] instead
/// (the claim collapses to "Pure eBPF builtin"; the forensic detail
/// stays with the doctor).
pub(crate) fn ebpf_lane() -> &'static str {
    option_env!("ZYNTRALIUM_EBPF_LANE").unwrap_or("dormant (not compiled)")
}

/// The Signature line this binary's version report carries
/// (NIGHT-dinner-4).
///
/// Full-life builds — source-built and both prebuilt lanes
/// alike, since the objects ride inside the binary either way —
/// carry the masterclass signature (the cosmostrix
/// `COSMIC_DRAGON_SIGNATURE` lineage). A dormant build carries no
/// objects at all, and the claims discipline does not let its report
/// say "Pure eBPF" about eBPF surfaces that answer their honest
/// refusal, so it gets the honest variant: same prefix, same
/// attribution, swapped claim. The dormant match keys on the exact
/// stamp value [`ebpf_lane`] documents; every path that compiles
/// eBPF code stamps a lane explicitly, so a full build can never
/// fall into the dormant arm.
fn signature_line() -> String {
    format!("Signature: {}", provenance_view().manifest)
}

/// The plain-text body of the version report (everything after the
/// brand header). Separated from [`print_version_report`] so tests can
/// assert the full line set without capturing stdout.
/// The copyright window (night-ux-orion-2): the first year is the
/// project's founding year and never moves; the trailing year rolls
/// at a new-year release, and freezes forever at an acquisition.
pub(crate) const COPYRIGHT_YEAR: &str = "2025-2027";

fn version_body() -> String {
    let provenance = provenance_view();
    // night-critical-estate: the six-depth ladder is evaluated over
    // the SAME single provenance pass the lines below render — one
    // evaluation shared with `zyntralium sig`, so `depth-verdict=N/6`
    // here and the report's verdict line can never disagree.
    let ladder = sig_ladder::evaluate(&provenance);
    // The one body line the owner marked for color
    // (night-signature-advanced-1): the Depth-matrix status line rides
    // the estate's status green — the hacker-green tier — while every
    // sibling line stays plain per the estate-parity law. ok() wraps
    // one line (the color layer refuses multi-line wraps) and degrades
    // to plain text when the capability says so.
    let depth_line = crate::output::ok(&provenance.depth_line(&format!(
        "{}/{}",
        ladder.depths_passed(),
        ladder.rows.len()
    )));
    format!(
        "Build: {} ({})\n\
         Build-time: {}\n\
         {}\n\
         {depth_line}\n\
         Copyright (c) {COPYRIGHT_YEAR} {}\n\
         {LICENSE_LINE}\n\
         Source: {REPOSITORY}",
        build_label(),
        build_hash(),
        build_time(),
        signature_line(),
        identity_of(&provenance.manifest),
    )
}

/// Print the full version report for `-V` / `--version`.
///
/// cosmostrix masterclass layout: brand header (name + version, then
/// the one-line description), followed by plain build facts. **Plain
/// is a law, not a default (night-dragon-maintenance-8):** the body
/// rides the terminal's default color — the estate siblings
/// (zejtron, zylaxion, cosmostrix) print their build facts
/// uncolored, and a field report caught the whole body grey below
/// the description when a single grey() wrap spanned the six lines
/// (one SGR open, six painted lines). The color layer now refuses a
/// multi-line wrap in debug builds, and the only color decision this
/// report makes — the brand-wrapped two-line header — lives in
/// [`version_report_payload`], pinned by test. The
/// header is rendered in brand purple #A855F7 (regular weight,
/// exactly as the cosmostrix `version_report()` does) on a TTY,
/// degrading through 256-color/16-color tiers; when piped (non-TTY)
/// everything is plain text so ANSI codes never leak into scripts or
/// log files. The Signature line stays on its own line so it is easy
/// to grep from scripts (`zyntralium -V | grep Signature`).
///
/// ```text
/// zyntralium: v80.2.0
/// Per-app network rate limiter and traffic monitor for Linux. Pure eBPF. Boring and serious.
/// Build: pro-linux-amd64-v3-musl (ad36a81)
/// Build-time: 2026-09-18 01:30Z
/// Signature: Pure eBPF builtin — Official Build by rezky_nightky (oxyzenQ)
/// Depth-matrix: fp=247d2835ac8bde6a status=verified depth-verdict=6/6 anchor=b3:acf8e138... layers=d0:masked-words,d1:masked-words,d2:dual-fingerprint,d3:blake3-anchor (runtime depths; d4/d5 ride zyntralium sig) commit-sig=verified:9877FF11433117A3
/// Copyright (c) 2025-2027 rezky_nightky (oxyzenQ)
/// License: AGPL-3.0-only OR LicenseRef-Commercial
/// Source: https://github.com/oxyzenQ-systems/zyntralium
/// ```
///
/// (The Signature and Depth-matrix values above are the RUNTIME
/// materialization of the masked layers — the artifact itself carries
/// only opaque integers; see [`signature`]. The Depth-matrix line
/// renders in the estate's status green on a TTY, plain when piped.)
/// The `depth-verdict=N/6` field is the six-depth ladder's count
/// over the same pass (`zyntralium sig` renders every row's
/// sentence), and `commit-sig=` is the d5 verdict in its canonical
/// token set — `verified:<keyid>`, `unsigned`, `no-vcs`, or
/// `refused`; the sample shows a release build. A script gating on
/// full provenance checks `depth-verdict=6/6`, never `status=`
/// alone (docs/PROVENANCE.md).
///
/// The `Build:` line carries the canonical label from [`build_label`]:
/// `local-pro-native-musl` etc. for local alias builds (the alias
/// name under the `local-` marker), `pro-<platform id>` for release
/// binaries a user downloaded (the estate `pro-` prefix, no
/// `local-`), and `local-` + the detected `linux-<arch>-<libc>`
/// string for plain local builds (a crates.io install included). The
/// `Build-time:` line (NIGHT-hunt-6, cosmostrix parity) is stamped by
/// build.rs via the Hinnant civil-from-days algorithm — ISO 8601
/// `YYYY-MM-DD HH:MMZ` (night-pro-1, the estate-wide format), UTC-only, so
/// no timezone database is pulled into the binary and the stamp is
/// identical across build hosts. The `Signature:` line
/// (NIGHT-dinner-4) is the lane-honest one-line identity from
/// [`signature_line`] — "Pure eBPF builtin" on every full-life build
/// (the objects are embedded either way), "eBPF dormant" on a
/// `--no-default-features` build that must not claim objects it does
/// not carry — in the cosmostrix `COSMIC_DRAGON_SIGNATURE` style.
/// The lines it replaced live on elsewhere: the per-lane forensic
/// detail (`eBPF objects:`, NIGHT-ask-2) in `zyntralium doctor`'s Build
/// line and JSON (`build_flavor` / `ebpf_lane`, NIGHT-dinner-3), the
/// architecture story in the tagline's "Pure eBPF" and
/// docs/OQS_ZADC_ARCHITECTURE.md.
pub fn print_version_report() {
    let (header, body) = version_report_payload();
    println_safe!("{header}");
    println_safe!("{body}");
}

/// The `-V` payload in its two terminal shapes, separated so the
/// color law is testable without capturing stdout (the
/// [`version_body`] precedent): the brand-wrapped header lines and
/// the PLAIN build-facts body. Each header line carries its own
/// brand wrap — the single-line law (the two-line header was a
/// second latent instance the choke point caught the day it landed);
/// the body carries no color wrap by construction, so the
/// estate-parity law (default terminal color below the description)
/// cannot regress at the print site.
fn version_report_payload() -> (String, String) {
    (
        format!(
            "{}\n{}",
            crate::output::brand(&format!("{NAME}: v{VERSION}")),
            crate::output::brand(DESCRIPTION),
        ),
        version_body(),
    )
}

// The version report's oracle suite lives beside the code it pins,
// per the tree's split-test convention (the signature_tests
// precedent): one cfg(test) child module, compiled only in the test
// build.
#[cfg(test)]
#[path = "../../test/info/version_report_tests.rs"]
mod version_report_tests;

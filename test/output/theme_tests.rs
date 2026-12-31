// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Theme catalog pins (NIGHT-boost-18 / improve-27): the oQs
//! regression row (the default's encodings are byte-identical to the
//! pre-theme constants — the CLI's output cannot change; the default
//! was netrunner until night-cybermaster-2 renamed it), the cycle
//! wraparound in both directions (the cosmostrix modulo contract),
//! and the integrity walk over every theme x slot x capability.
//! The catalog's public face (names + brand RGBs) is pinned against
//! the BRANDING.md 2.2 palette table — and those calls are what keep
//! `name()`/`brand_rgb()` alive in the featureless test build (the
//! CI dead-code fix: their only other callers sit behind the ebpf
//! feature).

use super::{Slot, THEMES, Theme, active, cycle_from, escape_for, set};
use crate::output::color::ColorCapability;

/// The oQs regression row: every cell of the default table is
/// byte-identical to the constants the pre-theme color layer carried
/// — the pinned strings from src/output/color.rs's own tests. The
/// theme engine must be invisible until the monitor cycles it.
#[test]
fn oqs_default_is_byte_identical_to_the_pre_theme_constants() {
    let t = Theme::Oqs;
    // Brand: purple #A855F7, 256-index 135, 16-color magenta 35.
    assert_eq!(
        escape_for(t, Slot::Brand, false, ColorCapability::TrueColor),
        "\x1b[38;2;168;85;247m"
    );
    assert_eq!(
        escape_for(t, Slot::Brand, true, ColorCapability::TrueColor),
        "\x1b[1;38;2;168;85;247m"
    );
    assert_eq!(
        escape_for(t, Slot::Brand, false, ColorCapability::Color256),
        "\x1b[38;5;135m"
    );
    assert_eq!(
        escape_for(t, Slot::Brand, true, ColorCapability::Color256),
        "\x1b[1;38;5;135m"
    );
    assert_eq!(
        escape_for(t, Slot::Brand, false, ColorCapability::Color16),
        "\x1b[35m"
    );
    assert_eq!(
        escape_for(t, Slot::Brand, true, ColorCapability::Color16),
        "\x1b[1;35m"
    );
    // Ok: status green #50FA7B, 84, 32.
    assert_eq!(
        escape_for(t, Slot::Ok, false, ColorCapability::TrueColor),
        "\x1b[38;2;80;250;123m"
    );
    assert_eq!(
        escape_for(t, Slot::Ok, true, ColorCapability::Color256),
        "\x1b[1;38;5;84m"
    );
    assert_eq!(
        escape_for(t, Slot::Ok, false, ColorCapability::Color16),
        "\x1b[32m"
    );
    // Warn: yellow #FFEB3C, 220, 33.
    assert_eq!(
        escape_for(t, Slot::Warn, false, ColorCapability::TrueColor),
        "\x1b[38;2;255;235;60m"
    );
    assert_eq!(
        escape_for(t, Slot::Warn, true, ColorCapability::Color16),
        "\x1b[1;33m"
    );
    // Hot: champion red #FF3B30, 196, 91.
    assert_eq!(
        escape_for(t, Slot::Hot, false, ColorCapability::TrueColor),
        "\x1b[38;2;255;59;48m"
    );
    assert_eq!(
        escape_for(t, Slot::Hot, false, ColorCapability::Color256),
        "\x1b[38;5;196m"
    );
    assert_eq!(
        escape_for(t, Slot::Hot, false, ColorCapability::Color16),
        "\x1b[91m"
    );
    // Grey: calm grey #8B8B8B, 245, 90.
    assert_eq!(
        escape_for(t, Slot::Grey, false, ColorCapability::TrueColor),
        "\x1b[38;2;139;139;139m"
    );
    assert_eq!(
        escape_for(t, Slot::Grey, false, ColorCapability::Color256),
        "\x1b[38;5;245m"
    );
    assert_eq!(
        escape_for(t, Slot::Grey, false, ColorCapability::Color16),
        "\x1b[90m"
    );
    // Mono is empty everywhere.
    for slot in [Slot::Brand, Slot::Ok, Slot::Warn, Slot::Hot, Slot::Grey] {
        assert_eq!(escape_for(t, slot, false, ColorCapability::Mono), "");
        assert_eq!(escape_for(t, slot, true, ColorCapability::Mono), "");
    }
}

/// The cycle contract (cosmostrix modulo pattern): `t` steps
/// forward with wraparound; the pure math keeps both directions
/// (NIGHT-engrave-2 retired the `T` key, not the wraparound).
/// night-cybermaster-2 re-cut the ring to the owner's whitelist six.
#[test]
fn cycle_wraps_in_both_directions() {
    // Forward walk over the whole catalog, wrapping to the default.
    assert_eq!(cycle_from(Theme::Oqs, 1), Theme::ZCyberBlade);
    assert_eq!(cycle_from(Theme::ZCyberBlade, 1), Theme::CodenameStorm);
    assert_eq!(cycle_from(Theme::CodenameStorm, 1), Theme::Laser);
    assert_eq!(cycle_from(Theme::Laser, 1), Theme::Carbon);
    assert_eq!(cycle_from(Theme::Carbon, 1), Theme::AuroraBorealis);
    assert_eq!(
        cycle_from(Theme::AuroraBorealis, 1),
        Theme::Oqs,
        "forward wraps"
    );
    // Reverse walk: pinned math, unbound key (engrave-2).
    assert_eq!(
        cycle_from(Theme::Oqs, -1),
        Theme::AuroraBorealis,
        "reverse wraps"
    );
    assert_eq!(cycle_from(Theme::ZCyberBlade, -1), Theme::Oqs);
    assert_eq!(cycle_from(Theme::Laser, -1), Theme::CodenameStorm);
    assert_eq!(cycle_from(Theme::Carbon, -1), Theme::Laser);
    assert_eq!(cycle_from(Theme::AuroraBorealis, -1), Theme::Carbon);
    // Multi-step and the modulo math hold for larger jumps.
    assert_eq!(cycle_from(Theme::Oqs, 6), Theme::Oqs, "full lap");
    assert_eq!(cycle_from(Theme::Oqs, 7), Theme::ZCyberBlade);
    assert_eq!(cycle_from(Theme::Oqs, -7), Theme::AuroraBorealis);
}

/// Integrity walk: every theme x slot x capability produces a valid
/// SGR sequence (or the documented Mono empty string) and every
/// theme differs from the default at TrueColor depth. (The
/// title-suffix pins retired with the suffix itself — NIGHT-engrave-2
/// moved the theme name to the footer's status line.)
#[test]
fn catalog_integrity_walk() {
    let slots = [Slot::Brand, Slot::Ok, Slot::Warn, Slot::Hot, Slot::Grey];
    for theme in THEMES {
        for slot in slots {
            for bold in [false, true] {
                let esc = escape_for(theme, slot, bold, ColorCapability::TrueColor);
                assert!(
                    esc.starts_with("\x1b[") && esc.ends_with('m'),
                    "{:?}/{:?}/bold={} truecolor escape malformed: {esc:?}",
                    theme,
                    slot,
                    bold
                );
                let esc256 = escape_for(theme, slot, bold, ColorCapability::Color256);
                assert!(esc256.starts_with("\x1b[38;5;") || esc256.starts_with("\x1b[1;38;5;"));
                assert!(escape_for(theme, slot, bold, ColorCapability::Mono).is_empty());
            }
        }
        // Distinctness: every NON-default theme's brand escape
        // differs from the default's (a cycle that changes nothing is
        // a broken cycle); the default equals itself, trivially.
        let default_brand = escape_for(Theme::Oqs, Slot::Brand, false, ColorCapability::TrueColor);
        let theme_brand = escape_for(theme, Slot::Brand, false, ColorCapability::TrueColor);
        if theme == Theme::Oqs {
            assert_eq!(theme_brand, default_brand, "the default is itself");
        } else {
            assert_ne!(
                theme_brand, default_brand,
                "{theme:?} brand must differ from the default"
            );
        }
    }
}

/// The global state: set/cycle/active round-trip, and the default is
/// oQs before anything writes it. Restores the default on the
/// way out — the color-layer shape tests run in parallel and read
/// through this global (their assertions are shape-based, so any
/// theme passes them, but hygiene is cheap).
#[test]
fn global_state_round_trips_and_restores() {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            set(Theme::Oqs);
        }
    }
    let _guard = Restore;
    assert_eq!(active(), Theme::Oqs, "the process default");
    set(Theme::Laser);
    assert_eq!(active(), Theme::Laser);
    assert_eq!(
        super::cycle(1),
        Theme::Carbon,
        "cycle returns what it became (laser's neighbor is carbon)"
    );
    assert_eq!(active(), Theme::Carbon);
    assert_eq!(super::cycle(-1), Theme::Laser);
    assert_eq!(active(), Theme::Laser);
    // The catalog's wraparound (cybermaster-2's six-wide ring: the
    // last theme steps forward into the default, and the default
    // steps back into the last).
    set(Theme::AuroraBorealis);
    assert_eq!(super::cycle(1), Theme::Oqs, "forward wraps");
    assert_eq!(active(), Theme::Oqs);
    assert_eq!(super::cycle(-1), Theme::AuroraBorealis, "reverse wraps");
    assert_eq!(active(), Theme::AuroraBorealis);
}

/// The catalog's public face, pinned against BRANDING.md 2.2: every
/// theme's name and brand RGB match the documented palette — the
/// footer's status line renders the name (NIGHT-engrave-2) and the
/// border gradient ramps the brand RGB (NIGHT-boost-20), so neither
/// may drift from the docs. These calls also keep both methods alive
/// in the plain (non-ebpf) test build, where their only other
/// callers sit behind the monitor feature — the exact gap that
/// reddened CI for six commits (`-D dead-code` on the default
/// featureless test build after engrave-2 retired the title-suffix
/// pin; a test-only gap, the shipped binary was never wrong).
/// night-cybermaster-2: the catalog re-cut to the owner's whitelist
/// six (the default renamed netrunner -> oQs, the retired eleven
/// living on in git history, never in this table).
#[test]
fn catalog_names_and_brand_rgbs_match_the_branding_docs() {
    let pinned: [(Theme, &str, (u8, u8, u8)); 6] = [
        (Theme::Oqs, "oQs", (168, 85, 247)),
        (Theme::ZCyberBlade, "z_cyber_blade", (0, 200, 255)),
        (Theme::CodenameStorm, "codename_storm", (148, 0, 211)),
        (Theme::Laser, "laser", (255, 0, 72)),
        (Theme::Carbon, "carbon", (214, 214, 214)),
        (Theme::AuroraBorealis, "aurora_borealis", (146, 255, 0)),
    ];
    assert_eq!(
        THEMES.len(),
        pinned.len(),
        "the catalog and the documented palette stay in lockstep"
    );
    for (theme, name, rgb) in pinned {
        assert_eq!(
            theme.name(),
            name,
            "{theme:?} name matches the BRANDING.md 2.2 spelling"
        );
        assert_eq!(
            theme.brand_rgb(),
            rgb,
            "{theme:?} brand RGB matches the BRANDING.md 2.2 hex"
        );
        // The slot! table and brand_rgb() derive from the same
        // numbers: the TrueColor brand escape and the gradient's
        // ramp source cannot drift apart.
        let (r, g, b) = rgb;
        assert_eq!(
            escape_for(theme, Slot::Brand, false, ColorCapability::TrueColor),
            format!("\x1b[38;2;{r};{g};{b}m"),
            "{theme:?} truecolor brand escape derives from brand_rgb()"
        );
        // The engraved spelling contract: the status line renders
        // `theme {name}` — every name lowercase except the default's
        // exact oQs brand spelling (BRANDING.md 3.3's law).
        assert!(
            name == "oQs" || name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
            "{theme:?} name is the BRANDING spelling"
        );
    }
}

/// The night-cybermaster-2 catalog pins (the owner's whitelist
/// six): the new seats' 256-depth indices — nearest-cube for the
/// brand/ok slots (hue reads true, computed under the lts-9
/// squared-RGB metric and re-verified before landing), the
/// documented visibility corners where hue holds — and the 16-color
/// picks that keep every theme's slots pairwise distinct.
#[test]
fn cybermaster2_whitelist_follows_the_fallback_contract() {
    let idx256 = |t: Theme, s: Slot| escape_for(t, s, false, ColorCapability::Color256);
    let sgr16 = |t: Theme, s: Slot| escape_for(t, s, false, ColorCapability::Color16);

    // Nearest-cube brand/ok (hue must read true):
    // z_cyber_blade: electric blue brand 45 (0,215,255), mint ok 49.
    assert_eq!(idx256(Theme::ZCyberBlade, Slot::Brand), "\x1b[38;5;45m");
    assert_eq!(idx256(Theme::ZCyberBlade, Slot::Ok), "\x1b[38;5;49m");
    // codename_storm: darkviolet brand 92 (135,0,215), mint ok 84.
    assert_eq!(idx256(Theme::CodenameStorm, Slot::Brand), "\x1b[38;5;92m");
    assert_eq!(idx256(Theme::CodenameStorm, Slot::Ok), "\x1b[38;5;84m");
    // laser: the He-Ne beam brand 197 (255,0,95), vivid-green ok 42.
    assert_eq!(idx256(Theme::Laser, Slot::Brand), "\x1b[38;5;197m");
    assert_eq!(idx256(Theme::Laser, Slot::Ok), "\x1b[38;5;42m");
    // aurora_borealis: the green line brand 118 (135,255,0),
    // emerald ok 42 — distinct from the brand's chartreuse.
    assert_eq!(idx256(Theme::AuroraBorealis, Slot::Brand), "\x1b[38;5;118m");
    assert_eq!(idx256(Theme::AuroraBorealis, Slot::Ok), "\x1b[38;5;42m");

    // Warn/hot: the corner where the family holds, the rung where
    // the palette earns it. z_cyber_blade's soft amber joins the
    // khaki rung 221 (the retired night_cyber precedent) and its
    // champion rides the saturated red corner 196 (night-cybermaster-3);
    // codename_storm keeps the
    // curiosity lineage's khaki 221 and crimson corner 197; laser's
    // near-pure yellow warn takes the gold corner 220, its deep
    // crimson housing the 161 rung; aurora's pale gold takes 221,
    // its nitrogen-pink fringe the 204 corner.
    assert_eq!(idx256(Theme::ZCyberBlade, Slot::Warn), "\x1b[38;5;221m");
    assert_eq!(idx256(Theme::ZCyberBlade, Slot::Hot), "\x1b[38;5;196m");
    assert_eq!(idx256(Theme::CodenameStorm, Slot::Warn), "\x1b[38;5;221m");
    assert_eq!(idx256(Theme::CodenameStorm, Slot::Hot), "\x1b[38;5;197m");
    assert_eq!(idx256(Theme::Laser, Slot::Warn), "\x1b[38;5;220m");
    assert_eq!(idx256(Theme::Laser, Slot::Hot), "\x1b[38;5;161m");
    assert_eq!(idx256(Theme::AuroraBorealis, Slot::Warn), "\x1b[38;5;221m");
    assert_eq!(idx256(Theme::AuroraBorealis, Slot::Hot), "\x1b[38;5;204m");

    // 16-color picks: the identity takes the bright rung where the
    // voice demands it — codename_storm's darkviolet brand the
    // BRIGHT magenta 95 (the curiosity lineage), laser's rose beam
    // the BRIGHT red 91 with its champion on the dark red 31 so
    // identity outranks danger, aurora's green line the BRIGHT
    // green 92; z_cyber_blade's cyan needs no bright escape (its
    // champion takes the BRIGHT red 91, no collision).
    assert_eq!(sgr16(Theme::ZCyberBlade, Slot::Brand), "\x1b[36m");
    assert_eq!(sgr16(Theme::ZCyberBlade, Slot::Hot), "\x1b[91m");
    assert_eq!(sgr16(Theme::CodenameStorm, Slot::Brand), "\x1b[95m");
    assert_eq!(sgr16(Theme::Laser, Slot::Brand), "\x1b[91m");
    assert_eq!(sgr16(Theme::Laser, Slot::Hot), "\x1b[31m");
    assert_eq!(sgr16(Theme::AuroraBorealis, Slot::Brand), "\x1b[92m");
}

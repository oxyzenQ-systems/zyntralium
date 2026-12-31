// SPDX-FileCopyrightText: 2025-2026 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-oQs-1: the depth report's two cgroup-path sinks never emit a
//! control byte. A cgroup directory name is whoever created the
//! cgroup's choice — kernel `cgroup_mkdir` refuses every byte but
//! '\n' — so an OSC 52 payload, a CR, or the 8-bit CSI in a delegated
//! cgroup's name would otherwise reach the operator's terminal through
//! the text report and the JSON `name` / `cgroup_path` fields.

use super::{cgroup_abs_path, package_name};

/// OSC 52 (clipboard write), an ESC-bracket screen code, a CR (line
/// forgery) and the 8-bit CSI (U+009B) — the shapes a terminal acts on.
const CRAFTED: &str = "/user.slice/\x1b]52;c;ZWFzdXI=\x07\x1b[2J\r\u{9b}0;t\u{7}x";

fn assert_no_control(labelled: &str, out: &str) {
    assert!(
        !out.chars().any(char::is_control),
        "{labelled} emitted a control byte: {out:?}"
    );
}

#[test]
fn package_name_ladder_sanitizes_both_rungs() {
    let from_comm = package_name(Some("curl\x1b[2J"), Some(CRAFTED));
    assert_eq!(from_comm, "curl?[2J");
    let from_path = package_name(None, Some(CRAFTED));
    assert_no_control("the basename rung", &from_path);
    assert!(
        from_path.starts_with("?]52;c;ZWFzdXI="),
        "the OSC bytes became '?': {from_path:?}"
    );
    assert_eq!(package_name(None, Some("/")), "unknown");
}

#[test]
fn cgroup_abs_path_sanitizes_the_reported_path() {
    let abs = cgroup_abs_path(Some(CRAFTED)).expect("a path");
    assert_no_control("cgroup_abs_path", &abs);
    assert!(abs.starts_with("/sys/fs/cgroup/user.slice/"), "{abs:?}");
    assert_eq!(cgroup_abs_path(None), None);
}

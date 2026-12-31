// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The protocol-reach half of the --depth traffic pins, split from
//! depth_traffic_tests.rs at the 600-LOC owner cap (a pure move,
//! gates green in between; night-cybermaster-4): the families the
//! section must carry — connected UDP (the encrypted/quic tag), raw
//! sockets (the no-l4-truth tag, the unbound shape), and the v6
//! tables under their own family spellings. The fixture helpers
//! stay in the composition half; this file reads them through the
//! sibling module.

use super::tests::{census, delta, join, socket};
use super::*;
use crate::ebpf::connections::{ProcessDetail, Proto, SocketInfo};

/// night-audit-6 pin: a CONNECTED UDP socket (the QUIC-client shape,
/// /proc/net/udp state 01) reaches the depth report's traffic rows —
/// the former census gate accepted only CLOSE rows, which hid every
/// connected-UDP endpoint from the focus window's text report while
/// the JSON document kept carrying it. The row renders with the udp
/// tag and its joined window figures when the cookie resolves.
#[test]
fn connected_udp_reaches_the_traffic_rows() {
    let mut conns = ConnectionMap::new();
    let udp_sock = SocketInfo {
        inode: 42,
        proto: Proto::Udp,
        remote: "142.250.191.78:443".to_string(),
        state: "ESTABLISHED",
        queued: false,
        cookie: Some(2001),
        deep: None,
    };
    let tcp_sock = socket("93.184.216.34:443", Some(1001));
    conns.insert(
        1234,
        CgroupConnections {
            total_procs: 1,
            socket_holders: vec![ProcessDetail {
                pid: 4242,
                comm: "brave".to_string(),
                sockets: vec![tcp_sock, udp_sock],
            }],
        },
    );
    let mut bytes = join();
    bytes.insert(1001, SocketBytes { dl: 300, ul: 100 });
    bytes.insert(2001, SocketBytes { dl: 5000, ul: 700 });

    let focus = traffic_focus(
        1234,
        3,
        &[delta(1234, 100, 5000)],
        Some(&conns),
        &bytes,
        &HashMap::new(),
    );
    let text = traffic_section_lines(&focus).join("\n");
    assert!(
        text.contains("142.250.191.78:443 udp ESTABLISHED [dl 1.7 KB/s | ul 233 B/s]"),
        "the connected-UDP row renders with its figures over the 3s window (5000/3 rounds 1667 B/s), got: {text}"
    );
    // Movers-first: the UDP socket out-ate the TCP one, so it ranks first.
    let udp_line = focus
        .endpoints
        .iter()
        .find(|e| e.proto == "udp")
        .expect("the connected-UDP endpoint survives the census gate");
    assert_eq!(udp_line.pid, 4242);
    assert_eq!(udp_line.dl, Some(5000));
}

/// night-improve-57 pin: a raw socket (SOCK_RAW from /proc/net/raw)
/// reaches the depth report's traffic rows. Before this round the
/// raw tables were not in the read_socket_tables walk, so a process
/// using a raw socket showed its bytes in the cgroup total but no
/// detail line in the eagle-eyes tree (the BPF observer is
/// protocol-agnostic — keyed on cgroup + socket cookie — so the
/// bytes were counted, just not attributed to an endpoint). This pin
/// mirrors the night-audit-6 connected-UDP pin for the raw arm: a
/// raw socket with a resolved cookie joins to its window bytes and
/// renders with the `raw` tag. The remote may be `0.0.0.0:0` for an
/// unconnected raw socket (sendto-based tools), so the row spells
/// `0.0.0.0:0 raw CLOSE [dl X | ul Y]` honestly.
#[test]
fn raw_socket_reaches_the_traffic_rows() {
    let mut conns = ConnectionMap::new();
    let raw_sock = SocketInfo {
        inode: 42,
        proto: Proto::Raw,
        remote: "1.2.3.4:0".to_string(),
        state: "ESTABLISHED",
        queued: false,
        cookie: Some(3001),
        deep: None,
    };
    let tcp_sock = socket("93.184.216.34:443", Some(1001));
    conns.insert(
        1234,
        CgroupConnections {
            total_procs: 1,
            socket_holders: vec![ProcessDetail {
                pid: 4242,
                comm: "ping".to_string(),
                sockets: vec![tcp_sock, raw_sock],
            }],
        },
    );
    let mut bytes = join();
    bytes.insert(1001, SocketBytes { dl: 300, ul: 100 });
    bytes.insert(3001, SocketBytes { dl: 8000, ul: 200 });

    let focus = traffic_focus(
        1234,
        3,
        &[delta(1234, 100, 8000)],
        Some(&conns),
        &bytes,
        &HashMap::new(),
    );
    let text = traffic_section_lines(&focus).join("\n");
    assert!(
        text.contains("1.2.3.4:0 raw ESTABLISHED [dl 2.7 KB/s | ul 67 B/s]"),
        "the raw socket row renders with its figures over the 3s window (8000/3 rounds 2667 B/s), got: {text}"
    );
    // Movers-first: the raw socket out-ate the TCP one (8.3 KB vs
    // 400 B), so it ranks first — the operator sees the raw socket
    // at the top of the section, exactly the visibility the round
    // opened.
    let raw_line = focus
        .endpoints
        .iter()
        .find(|e| e.proto == "raw")
        .expect("the raw endpoint survives the census gate");
    assert_eq!(raw_line.pid, 4242);
    assert_eq!(raw_line.dl, Some(8000));
    assert_eq!(raw_line.ul, Some(200));
    // Movers-first ordering: the raw endpoint ranks above the TCP one.
    assert_eq!(focus.endpoints[0].proto, "raw");
    assert_eq!(focus.endpoints[1].proto, "tcp");
}

/// night-improve-57 pin: an UNCONNECTED raw socket (the sendto-based
/// shape — nmap, custom IP tools) reaches the traffic rows too. The
/// remote is `0.0.0.0:0` because the kernel reports no destination
/// for a raw socket that hasn't called connect(), but the bytes ARE
/// counted by the BPF observer and the cookie join attributes them
/// to this socket. The row spells `0.0.0.0:0 raw CLOSE [dl X | ul Y]`
/// — the honest shape: the operator sees "this process has a raw
/// socket moving bytes" even when the destination is unknown to
/// /proc/net/raw.
#[test]
fn unbound_raw_socket_reaches_the_traffic_rows() {
    let mut conns = ConnectionMap::new();
    let raw_sock = SocketInfo {
        inode: 42,
        proto: Proto::Raw,
        remote: "0.0.0.0:0".to_string(),
        state: "CLOSE",
        queued: false,
        cookie: Some(3001),
        deep: None,
    };
    conns.insert(
        1234,
        CgroupConnections {
            total_procs: 1,
            socket_holders: vec![ProcessDetail {
                pid: 4242,
                comm: "nmap".to_string(),
                sockets: vec![raw_sock],
            }],
        },
    );
    let mut bytes = join();
    bytes.insert(3001, SocketBytes { dl: 500, ul: 1500 });

    let focus = traffic_focus(
        1234,
        3,
        &[delta(1234, 1500, 500)],
        Some(&conns),
        &bytes,
        &HashMap::new(),
    );
    let text = traffic_section_lines(&focus).join("\n");
    assert!(
        text.contains("0.0.0.0:0 raw CLOSE [dl 167 B/s | ul 500 B/s]"),
        "the unbound raw socket row renders with its figures over the 3s window (500/3 rounds 167 B/s), got: {text}"
    );
    let raw_line = focus
        .endpoints
        .iter()
        .find(|e| e.proto == "raw")
        .expect("the unbound raw endpoint survives the census gate");
    assert_eq!(raw_line.remote, "0.0.0.0:0");
    assert_eq!(raw_line.state, "CLOSE");
}

/// night-private-research-7 pin: the window's own denominator — the
/// exact shape of the owner's transcript. A 30s window that booked
/// 1.2 MB renders 40 KB/s (not the raw 1.2 MB a reader once mistook
/// for a rate against a 200 KB/s policy), and the endpoint figure
/// rides the same denominator as the header it sits under.
#[test]
fn window_figures_divide_by_the_windows_own_seconds() {
    let conns = census();
    let mut bytes = join();
    bytes.insert(
        1001,
        SocketBytes {
            dl: 1_200_000,
            ul: 28_200,
        },
    );
    let focus = traffic_focus(
        1234,
        30,
        &[delta(1234, 33_300, 1_200_000)],
        Some(&conns),
        &bytes,
        &HashMap::new(),
    );
    let text = traffic_section_lines(&focus).join("\n");
    assert!(
        text.contains("network traffic (30s focus · arrival): dl 40.0 KB/s · ul 1.1 KB/s"),
        "1.2 MB over 30s is 40 KB/s — the owner's own transcript math, got: {text}"
    );
    assert!(
        text.contains("142.250.191.78:443 tcp ESTABLISHED [dl 40.0 KB/s | ul 940 B/s]"),
        "the endpoint rides the same denominator (28_200/30 = 940 B/s), got: {text}"
    );
}

/// night-improve-62 pin: the v6 family speaks at the row tag — the
/// same lane the udp (audit-6) and raw (improve-57) tags were pinned
/// in. Before the split, a /proc/net/tcp6 row read `tcp` at the tag
/// and the family reached the eye only through the bracketed remote;
/// now the row reads its family at the tag (`tcp6`), the ss and
/// netstat spelling. The census fallback row (the no-focus listing)
/// carries the same suffix — both surfaces speak through the one
/// as_str spelling.
#[test]
fn v6_sockets_reach_the_traffic_rows_with_their_family_tag() {
    let mut conns = ConnectionMap::new();
    let tcp6_sock = SocketInfo {
        inode: 42,
        proto: Proto::Tcp6,
        remote: "[2001:db8::1]:443".to_string(),
        state: "ESTABLISHED",
        queued: false,
        cookie: Some(4001),
        deep: None,
    };
    conns.insert(
        1234,
        CgroupConnections {
            total_procs: 1,
            socket_holders: vec![ProcessDetail {
                pid: 4242,
                comm: "curl".to_string(),
                sockets: vec![tcp6_sock],
            }],
        },
    );
    let mut bytes = join();
    bytes.insert(4001, SocketBytes { dl: 9000, ul: 300 });

    let focus = traffic_focus(
        1234,
        3,
        &[delta(1234, 300, 9000)],
        Some(&conns),
        &bytes,
        &HashMap::new(),
    );
    let text = traffic_section_lines(&focus).join("\n");
    assert!(
        text.contains("[2001:db8::1]:443 tcp6 ESTABLISHED [dl 3.0 KB/s | ul 100 B/s]"),
        "the tcp6 row renders with its family at the tag (9000/3 = 3.0 KB/s), got: {text}"
    );
    let tcp6_line = focus
        .endpoints
        .iter()
        .find(|e| e.proto == "tcp6")
        .expect("the tcp6 endpoint survives the census gate");
    assert_eq!(tcp6_line.remote, "[2001:db8::1]:443");
    // The census fallback (no focus window) carries the same suffix.
    let fallback =
        traffic_section(None, conns.get(1234), None).expect("the fallback section renders");
    assert!(
        fallback
            .join("\n")
            .contains("curl (4242) → [2001:db8::1]:443 tcp6 ESTABLISHED"),
        "the census fallback row spells the family too, got: {fallback:?}"
    );
}

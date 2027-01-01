// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! The deep figure family (night-netrunner-4, the netrunner-3
//! design's sections 4.3 and 4.4): the secondary deep line under a
//! ranked row, the focus view's per-endpoint suffixes, and the tag
//! family that renders what the kernel cannot measure — honestly.
//!
//! The datapath stays byte-identical (the design's own contract):
//! every figure here is a kernel-owned counter read the walk already
//! performed (TCP_INFO on the duplicated fd), displayed at the
//! cadence the truth actually has — the walk's 3s TTL. Absence is
//! information: a refused read renders the em dash, an unmeasurable
//! protocol renders its tag (`[encrypted/quic]` for sealed UDP,
//! `[no l4 truth]` for raw), and nothing ever renders a fabricated
//! zero. Two different absences, two different glyphs — the same
//! discipline the empty-board and waiting-for-traffic frames draw.
//!
//! Since night-cybermaster-3 the family is the monitor's default on
//! every view (the `--deep` flag retired, no legacy branch), so it
//! obeys the frame's zero-heap law: every figure is WRITTEN into the
//! caller's line (a pooled or owned String), never returned as a
//! fresh one — the `write_rate_or_dash` discipline. The steady-state
//! pins (test/ebpf/render/bench_floor.rs, bench_focus.rs) hold the
//! floor.

use std::fmt::Write as _;

use crate::ebpf::connections::{ConnectionMap, Proto, SocketInfo, TcpDeepWindow};
use crate::ebpf::loader::SocketBytes;

use super::detail::is_displayable;

/// Write a microsecond RTT figure the way an operator reads it:
/// whole milliseconds at or above 1 ms (trimmed of trailing zeros),
/// microseconds below. Pure — the deep lines' one number formatter.
pub(crate) fn write_rtt_us(us: u32, out: &mut String) {
    if us >= 1_000 {
        let ms = f64::from(us) / 1_000.0;
        if (ms - ms.trunc()).abs() < f64::EPSILON {
            let _ = write!(out, "{}ms", ms.trunc() as u64);
        } else {
            let _ = write!(out, "{ms:.1}ms");
        }
    } else {
        let _ = write!(out, "{us}us");
    }
}

/// The RFC 6298 jitter figure's spelling: `±9ms` rides the rtt
/// figure it qualifies (`19ms ±9ms`), so the pair reads as one
/// measurement, not two.
pub(crate) fn write_jitter_us(us: u32, out: &mut String) {
    out.push('±');
    write_rtt_us(us, out);
}

/// The window's retransmit share (pure): the count AND the ratio —
/// `1/712 segs (0.14%)` — so no consumer has to trust a bare
/// percentage. A zero denominator (a socket that sent nothing this
/// window yet retransmitted — a counter restart edge) renders the
/// count honestly and no ratio (absence where the math has no
/// input, never a fabricated figure).
pub(crate) fn write_retrans_share(retrans: u32, segs: u32, out: &mut String) {
    if segs == 0 {
        let _ = write!(out, "{retrans}/0 segs");
    } else {
        let pct = (f64::from(retrans) / f64::from(segs)) * 100.0;
        let _ = write!(out, "{retrans}/{segs} segs ({pct:.2}%)");
    }
}

/// The hungriest displayable endpoint of one cgroup (pure): the
/// walk's socket set ranked by the byte join's total (the focus
/// view's own law, one flat pass over every holder), stable within
/// equals. Byteless endpoints keep the walk's established-first
/// order behind the traffic-carriers — the exact
/// rank_endpoints_by_bytes discipline, widened to the whole row.
fn hungriest_endpoint(conns: &ConnectionMap, cgroup_id: u32) -> Option<&SocketInfo> {
    let detail = conns.get(cgroup_id)?;
    let mut best: Option<(&SocketInfo, u64)> = None;
    for holder in &detail.socket_holders {
        for socket in &holder.sockets {
            if !is_displayable(socket) {
                continue;
            }
            let total = socket
                .cookie
                .and_then(|c| conns.socket_bytes().get(&c))
                .map_or(0, |b: &SocketBytes| b.dl.saturating_add(b.ul));
            if best.is_none_or(|(_, t)| total > t) {
                best = Some((socket, total));
            }
        }
    }
    best.map(|(s, _)| s)
}

/// One ranked row's quality figures (night-engrave-monitor, the
/// Band edition): the SAME selection the deep line makes — the
/// row's hungriest displayable endpoint — exposed as data for the
/// quality rung's row cells. Above the stage width the figures
/// ride the row and the deep line retires (every app costs one
/// row); below it the deep line keeps rendering from
/// [`push_row_deep_line`]. One selection, two seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowQuality {
    /// A TCP endpoint: its readable deep window, or `None` when the
    /// walk tracked the socket but the read did not happen (the em
    /// dash per figure — the row has TCP, a `0` would be a claim
    /// nobody made).
    Tcp { win: Option<TcpDeepWindow> },
    /// A protocol the kernel cannot measure: sealed UDP (`quic`)
    /// and raw sockets (`no l4 truth`) — the tag family's row form.
    Tag { quic: bool },
}

/// The row's quality selection (pure): `None` when the row holds
/// nothing displayable (no sockets, or no connection map this
/// frame) — the cells render the em dash.
pub(crate) fn row_quality(conns: Option<&ConnectionMap>, cgroup_id: u32) -> Option<RowQuality> {
    let conns = conns?;
    let socket = hungriest_endpoint(conns, cgroup_id)?;
    Some(match socket.proto {
        Proto::Tcp | Proto::Tcp6 => RowQuality::Tcp {
            win: socket
                .cookie
                .and_then(|c| conns.deep_window().get(&c))
                .copied(),
        },
        Proto::Udp | Proto::Udp6 => RowQuality::Tag { quic: true },
        Proto::Raw | Proto::Raw6 => RowQuality::Tag { quic: false },
    })
}

impl RowQuality {
    /// The quality rung's retrans cell: the share `N/M` — the
    /// walk-to-walk retransmit count over the window's segments,
    /// the count AND its denominator in one figure (the deep line's
    /// `N/M segs (P%)` with the percentage left to the report). A
    /// pair wider than the cell degrades to the bare count; a row
    /// without a readable TCP window renders the em dash. Written
    /// into `out` through a pooled scratch — no fresh String.
    pub(crate) fn write_retrans_cell(self, out: &mut String, w: usize) {
        match self {
            Self::Tcp { win: Some(win) } => {
                let mut scratch = super::pooled_line();
                let _ = write!(scratch, "{}/{}", win.retrans_window, win.segs_out_window);
                if scratch.chars().count() <= w {
                    out.push_str(&scratch);
                } else {
                    let _ = write!(out, "{}", win.retrans_window);
                }
                super::recycle_line(scratch);
            }
            Self::Tcp { win: None } | Self::Tag { .. } => out.push('—'),
        }
    }

    /// The quality rung's rtt cell: the RFC 6298 pair `rtt ± jitter`
    /// (`19ms ±9ms`); a pair wider than the cell degrades to the rtt
    /// figure alone — never a cut figure. An unreadable window
    /// renders the em dash; the unmeasurable protocols render their
    /// tag (`quic`, `no l4 truth`).
    pub(crate) fn write_rtt_cell(self, out: &mut String, w: usize) {
        match self {
            Self::Tcp { win: Some(win) } => {
                let mut scratch = super::pooled_line();
                write_rtt_us(win.rtt_us, &mut scratch);
                scratch.push(' ');
                write_jitter_us(win.rttvar_us, &mut scratch);
                if scratch.chars().count() <= w {
                    out.push_str(&scratch);
                } else {
                    write_rtt_us(win.rtt_us, out);
                }
                super::recycle_line(scratch);
            }
            Self::Tcp { win: None } => out.push('—'),
            Self::Tag { quic: true } => out.push_str("quic"),
            Self::Tag { quic: false } => out.push_str("no l4 truth"),
        }
    }
}

/// One ranked row's deep line (night-netrunner-4, the design's
/// section 4.3): the row's hungriest endpoint's deep figures — for
/// TCP the kernel's own `rtt X ±Y · retrans N/M segs (P%)` family
/// with the row's TCP endpoint count; for UDP/raw the protocol tag
/// the kernel cannot argue with. Written into `out`; false when the
/// row holds nothing displayable (no deep line — absence, not an
/// empty promise) and `out` is left untouched.
pub(crate) fn push_row_deep_line(
    conns: Option<&ConnectionMap>,
    cgroup_id: u32,
    out: &mut String,
) -> bool {
    let Some(conns) = conns else {
        return false;
    };
    let Some(socket) = hungriest_endpoint(conns, cgroup_id) else {
        return false;
    };
    match socket.proto {
        Proto::Tcp | Proto::Tcp6 => {
            let tcp_eps = conns.get(cgroup_id).map_or(0, |d| {
                d.socket_holders
                    .iter()
                    .flat_map(|h| h.sockets.iter())
                    .filter(|s| matches!(s.proto, Proto::Tcp | Proto::Tcp6))
                    .count()
            });
            out.push_str("rtt ");
            match socket.cookie.and_then(|c| conns.deep_window().get(&c)) {
                Some(win) => {
                    write_rtt_us(win.rtt_us, out);
                    out.push(' ');
                    write_jitter_us(win.rttvar_us, out);
                    out.push_str(" · retrans ");
                    write_retrans_share(win.retrans_window, win.segs_out_window, out);
                }
                // TCP tracked but no readable window (first walk, or
                // the dup was refused): the em dash per figure — the
                // row has TCP, the read did not happen, `0` would be
                // a claim nobody made.
                None => out.push_str("— · retrans —"),
            }
            let _ = write!(out, " · {tcp_eps} tcp eps");
        }
        Proto::Udp | Proto::Udp6 => out.push_str("[encrypted/quic]"),
        Proto::Raw | Proto::Raw6 => out.push_str("[no l4 truth]"),
    }
    true
}

/// The focus view's per-endpoint deep suffix (the design's section
/// 4.3, the inline suffix family the `[dl | ul]` figures ride),
/// written into `out`: TCP gains ` [rtt Xms ±Yms | retrans N/M (Z%)]`
/// (or the em-dash figures when the window was not readable), UDP
/// gains ` [encrypted/quic]`, raw gains ` [no l4 truth]`.
pub(crate) fn push_endpoint_deep_suffix(
    socket: &SocketInfo,
    conns: Option<&ConnectionMap>,
    out: &mut String,
) {
    match socket.proto {
        Proto::Tcp | Proto::Tcp6 => {
            out.push_str(" [rtt ");
            match socket.cookie.and_then(|c| conns?.deep_window().get(&c)) {
                Some(win) => {
                    write_rtt_us(win.rtt_us, out);
                    out.push(' ');
                    write_jitter_us(win.rttvar_us, out);
                    out.push_str(" · retrans ");
                    write_retrans_share(win.retrans_window, win.segs_out_window, out);
                }
                None => out.push_str("— · retrans —"),
            }
            out.push(']');
        }
        Proto::Udp | Proto::Udp6 => out.push_str(" [encrypted/quic]"),
        Proto::Raw | Proto::Raw6 => out.push_str(" [no l4 truth]"),
    }
}

/// The deep family's law line (the design's section 4.3; retired
/// from the live footer by night-cybermaster-4 option A): the three
/// laws the deep figures ride, spelled once — the figures on screen
/// never outrun the space to explain them. Two homes since the
/// retirement: the `--depth` report's traffic section (below) and
/// the `ee --help` reference.
pub(crate) fn deep_law_line() -> &'static str {
    "deep: rtt ± is RFC 6298 rttvar · retrans counted per 3s walk · quic = [encrypted/quic]"
}

#[cfg(test)]
#[path = "../../../test/ebpf/render/deep_tests.rs"]
mod deep_tests;

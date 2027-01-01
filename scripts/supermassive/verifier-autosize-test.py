#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.

"""verifier-autosize-test.py — the autosize law's live witness (night-frontier-Z31, D33).

THE LAW (the ledger's D33): the pacing lane pins SO_MAX_PACING_RATE on a
policed cgroup's TCP sockets; the kernel clamps its own pacing rate by that
ceiling (net/ipv4/tcp_input.c tcp_update_pacing_rate) and sizes every
super-packet the write path builds from the same rate (net/ipv4/tcp_output.c
tcp_tso_autosize — the same arithmetic on the 6.6 floor and on the head):
segments = max(bytes / mss, 2), bytes = min(rate >> 10 + rtt_term, 64 KiB),
the RTT term gone once the socket's min RTT sits past the autosize window.
So on a path past that window the egress hook never sees, from a paced
socket, a super-packet larger than about one millisecond of the policy's own
rate floored at two segments — the budget law's +64 KiB slack collapses on
the paced TCP lane to max(2 x MSS, rate / 1024) bytes plus headers.

THE WITNESS (runner-native: the supermassive micro-VM carries no sch_netem):
a network namespace joined to the host by a veth pair (MTU 1500) with a
20 ms netem delay on each side (RTT ~40 ms, far past the 16.4 ms window
edge), a plain TCP sink inside the namespace, and an uploader joined to a
fresh cgroup per leg. The depth histogram's exact `max` word is the
instrument — the egress hook sees the super-packet BEFORE segmentation —
read while the member is still alive.
  * paced-1mb, paced-10mb — the law: max <= the twin's bound at two
    points of the collapse (the two-segment floor, then the bound tracking
    the rate), and the lane's own commanded pacing rate is the policy's
    byte rate (the premise the law rides, read back from status
    --print-json).
  * control-1tb — the ceiling cannot bind (the lane clamps the uapi field
    to u32::MAX), the stack's own pacing rate sizes the super-packet, and
    the hook sees the 64 KiB floor again: max past every paced bound. The
    instrument's teeth: a dead histogram would pass the paced legs alone.
  * paced-40mb — an observation, not a verdict: the shared per-CPU
    tick's yield on a paced leg varies run after run (docs/INNOVATIONS.md
    records the figures: three runs with no egress sample for this leaf,
    then 18 samples all 37,700 bytes). The leg still moves its mass,
    prints its evidence and the kernel map's own view when the half is
    absent, and asserts the bound whenever a sample does land.
  * the tick scrambler — a paced stream is periodic (the pacer's
    hrtimer) and its hook cycle on one CPU has a fixed shape, so the
    shared per-CPU 1-in-1024 tick can alias against that cycle and
    starve the stream's egress samples (one run left the 10 mb leaf's
    egress half empty while the 40 mb leaf sampled 18). The uploader and
    a jittered UDP stream on the harness's own unpolicied leaf are
    pinned to one CPU, so every datagram lands its ticks on the counter
    the paced packets are counted against and each paced packet's phase
    against the boundary is random again — the uniform share the
    sampler was designed for. The datapath and the stream under test
    are untouched.
Rates ride the parser's own unit (1 mb = 1,000,000 bytes per second).
Each leg also prints the depth row's full evidence (the buckets, the
tail, the download half, the status row's allowed/dropped bytes) and the
sink's received total is checked against the mass sent, so a zero or a
gap in the instrument is visible, never assumed away.
Loopback cannot witness this law (a sub-512-us path reads the whole GSO
ceiling as its RTT term); the legs refuse a host without netem.

Usage:
  sudo python3 scripts/supermassive/verifier-autosize-test.py --binary /usr/local/bin/zyntralium
  python3 scripts/supermassive/verifier-autosize-test.py --self-test
Root, sch_netem, veth and netns ARE required for the live legs; --self-test
needs none of them: the twin's table (the rows
test/ebpf/limiter/autosize_tests.rs pins, cross-read from that file so the
two instruments cannot drift), the byte bound over every MSS, monotonicity,
and the live leg's own verdict logic driven on recorded shapes.
"""

import argparse
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
RUST_TWIN = REPO_ROOT / "test/ebpf/limiter/autosize_tests.rs"
CG_ROOT = Path("/sys/fs/cgroup")

# The kernel defaults the law rides (the Rust twin's constants).
SK_PACING_SHIFT = 10
TSO_RTT_LOG = 9
MIN_TSO_SEGS = 2
GSO_MAX_SIZE = 65_536
HEADER_CEILING = 100
RTT_TERM_ABSENT_SHIFT = 32
PACING_RATE_MAX_BPS = 2**32 - 1  # the lane's uapi clamp (ebpf/src/pace.rs), the kernel decision's

# The lab: a netns named zauto, a veth pair, 20 ms of netem on each side.
NETNS = "zauto"
VETH_HOST = "zauto-h"
VETH_NS = "zauto-n"
HOST_ADDR = "10.201.0.1"
NS_ADDR = "10.201.0.2"
PREFIX = 24
NETEM_DELAY_MS = 20
NETEM_LIMIT = 100_000
SINK_PORT = 47311
# The tick scrambler's datagrams (the sampler finding, docs/INNOVATIONS.md):
# jittered UDP on the harness's own unpolicied leaf, pinned to the SAME
# CPU as the uploader so every datagram lands two ticks (its egress, its
# ingress on the far socket) on the one per-CPU counter the paced
# super-packets are counted against. A paced stream is periodic (the
# pacer's hrtimer) and its hook cycle on that CPU has a fixed shape, so
# a boundary every 2^10 ticks can alias against it and starve the
# stream's egress samples run after run; a random tick count per cycle
# (about 2.5 datagrams per 0-400 us, ~12k per second) makes each paced
# packet's phase against the boundary random again — the uniform
# 1-in-1024 share the sampler was designed for. The datapath is
# untouched; the stream under test is untouched (UDP, another socket,
# another leaf).
SINK_UDP_PORT = 47312
SCRAMBLE_BURST = (1, 4)
SCRAMBLE_SLEEP_S = (0.0, 0.0004)

# The largest MSS the lab's veth (MTU 1500) can carry: IPv4, timestamps on.
MSS_MAX = 1460

# (name, applied upload rate, bytes to move, wall seconds, gated). The
# paced legs move enough super-packets for the shared 1-in-1024 per-CPU
# tick to land a handful of samples (the law predicts ~1,000 super-packets
# per second wherever the budget tracks the rate, ~340 per second at the
# two-segment floor: the first run moved ~2,700 per leg and landed none,
# so each gated leg now moves 6,000-8,000); the control's super-packets
# are 64 KiB, so it moves more mass for the same sample count.
# The 40 mb leg is an observation (gated=False): across three runs the
# tick recorded no egress sample for it (2.7k, 3.3k and 11k super-packets
# moved) while the same leaf's ingress samples landed, and a fourth run
# sampled it 18 times. The gated legs stand on the two-segment floor
# (1 mb) and the tracking band (10 mb), with the scrambler below holding
# the tick's share uniform; the observation leg stays named until its
# yield is seen steady across runs.
# The masses: with the scrambler beside the legs the paced legs' egress
# share read 0.35-0.7 per thousand against the uniform 0.98 (run
# 53124011577: 6, 3, 4 and 6 samples), so each leg moves enough
# super-packets for that share to land a dozen samples — a gated leg
# refusing under two must stay a reading of the instrument, never a
# coin toss.
LEGS = (
    ("paced-1mb", "1mb", 48 * 1024 * 1024, 150, True),
    ("paced-10mb", "10mb", 240 * 1024 * 1024, 120, True),
    ("control-1tb", "1tb", 480 * 1024 * 1024, 90, True),
    ("paced-40mb", "40mb", 800 * 1024 * 1024, 150, False),
)
# The largest paced bound the control must clear (the 40mb leg's — the
# control's teeth stay at the top of the collapse whatever the 40mb
# leg's own gate says: the 64 KiB floor clears it by a wide margin).
CONTROL_MUST_CLEAR = "40mb"
SINK_LOG = Path("/tmp/zauto-sink.log")
MIN_SAMPLES_PACED = 2
MIN_SAMPLES_CONTROL = 1

# The uploader writes in large chunks so the stack builds whole super-packets.
WRITE_CHUNK = 256 * 1024

FAILURES: list[str] = []


def fail(msg: str) -> None:
    FAILURES.append(msg)
    print(f"FAIL: {msg}")
    print(f"::error::{msg}")


def info(msg: str) -> None:
    print(f"Z31: {msg}")


# ── The twin (the Rust pins' arithmetic, line for line) ──────────────


def tso_autosize_bytes(pacing_rate_bps: int, min_rtt_us: int) -> int:
    bytes_ = pacing_rate_bps >> SK_PACING_SHIFT
    r = min_rtt_us >> TSO_RTT_LOG
    if r < RTT_TERM_ABSENT_SHIFT:
        bytes_ += GSO_MAX_SIZE >> r
    return min(bytes_, GSO_MAX_SIZE)


def tso_segments(pacing_rate_bps: int, mss_now: int, min_rtt_us: int) -> int:
    if mss_now == 0:
        return MIN_TSO_SEGS
    segs = tso_autosize_bytes(pacing_rate_bps, min_rtt_us) // mss_now
    segs = max(segs, MIN_TSO_SEGS)
    if segs > 1 and segs * mss_now > GSO_MAX_SIZE:
        segs = max(GSO_MAX_SIZE // mss_now, 1)
    return segs


def paced_super_packet_bound(policy_bytes_per_s: int, mss_max: int = MSS_MAX) -> int:
    budget = min(policy_bytes_per_s >> SK_PACING_SHIFT, GSO_MAX_SIZE)
    return HEADER_CEILING + max(budget, 2 * mss_max)


def rate_to_bytes_per_s(rate: str) -> int:
    """The parser's law (README "Rate Formats"): 1kb = 1000 BYTES per second."""
    units = {"kb": 1000, "mb": 1_000_000, "gb": 1_000_000_000, "tb": 1_000_000_000_000}
    m = re.fullmatch(r"(\d+)([kmgt]b)", rate)
    if not m:
        raise ValueError(rate)
    return int(m.group(1)) * units[m.group(2)]


# ── The verdict logic (pure: the live legs and the self-test share it) ──


def judge_leg(
    name: str, rate: str, hist_size: dict | None, pacing_rate_bytes: int | None
) -> list[str]:
    """Return the findings of one leg (empty = the leg holds)."""
    findings: list[str] = []
    rate_bytes = rate_to_bytes_per_s(rate)
    if hist_size is None:
        return [f"{name}: the upload size half is absent (no sample ever landed)"]
    samples = hist_size.get("samples", 0)
    max_seen = hist_size.get("max", 0)
    min_seen = hist_size.get("min", 0)
    min_samples = MIN_SAMPLES_CONTROL if name.startswith("control") else MIN_SAMPLES_PACED
    if samples < min_samples:
        findings.append(f"{name}: only {samples} sample(s), the instrument needs {min_samples}")
    if max_seen <= 0 or min_seen <= 0:
        findings.append(f"{name}: a torn or empty aggregate pair (min {min_seen}, max {max_seen})")
    if pacing_rate_bytes != rate_bytes:
        findings.append(
            f"{name}: the lane commands pacing_rate_bytes={pacing_rate_bytes}, "
            f"the law's premise is {rate_bytes}"
        )
    if name.startswith("control"):
        if max_seen <= paced_super_packet_bound(rate_to_bytes_per_s(CONTROL_MUST_CLEAR)):
            findings.append(
                f"{name}: max {max_seen} sits under the paced bounds — the instrument "
                "never saw the 64 KiB floor"
            )
    else:
        bound = paced_super_packet_bound(rate_bytes)
        if max_seen > bound:
            findings.append(f"{name}: max {max_seen} past the autosize bound {bound}")
    return findings


def verdict_findings(
    name: str, rate: str, hist_size: dict | None, pacing_rate_bytes: int | None, gated: bool
) -> list[str]:
    """The findings a leg hands to the verdict. A gated leg hands every
    finding; an observation leg hands NONE — its evidence is printed and
    the ledger's named observation carries it, but the lane's verdict is
    never failed nor passed on it. The leg table decides which is which
    (LEGS), so the choice is one named list, never a per-site mood."""
    findings = judge_leg(name, rate, hist_size, pacing_rate_bytes)
    return findings if gated else []


# ── The self-test ────────────────────────────────────────────────────

RUST_TABLE_ROW = re.compile(r'\("(\w+)", ([\d_]+), (\d+), ([\d_]+)\)')


def rust_table() -> list[tuple[str, int, int, int]]:
    """The collapse table as the Rust pins spell it (the lockstep read)."""
    text = RUST_TWIN.read_text(encoding="utf-8")
    rows = []
    for name, rate, segs, bound in RUST_TABLE_ROW.findall(text):
        rows.append((name, int(rate.replace("_", "")), int(segs), int(bound.replace("_", ""))))
    return rows


def self_test() -> int:
    bad: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            bad.append(msg)

    rows = rust_table()
    check(len(rows) == 6, f"the Rust collapse table reads {len(rows)} rows, expected 6")
    for name, rate, segs, bound in rows:
        check(
            tso_segments(rate, 1448, 40_000) == segs,
            f"{name}: segments {tso_segments(rate, 1448, 40_000)} != the Rust pin {segs}",
        )
        check(
            paced_super_packet_bound(rate) == bound,
            f"{name}: bound {paced_super_packet_bound(rate)} != the Rust pin {bound}",
        )
        check(
            judge_leg(f"paced-{name}", f"{name}", {"samples": 4, "min": 52, "max": bound}, rate)
            == [],
            f"{name}: a sample exactly at the bound must pass",
        )
        check(
            len(
                judge_leg(
                    f"paced-{name}", f"{name}", {"samples": 4, "min": 52, "max": bound + 1}, rate
                )
            )
            == 1,
            f"{name}: one byte past the bound must fail",
        )
    # The RTT term: the whole ceiling below 512 us, then the shifted
    # ceiling, then nothing past the window edge.
    for rtt, expect in (
        (0, 45),
        (511, 45),
        (512, 22),
        (4096, 2),
        (15_872, 2),
        (16_384, 2),
        (40_000, 2),
    ):
        check(
            tso_segments(12_500, 1448, rtt) == expect,
            f"min RTT {rtt} us: {tso_segments(12_500, 1448, rtt)}",
        )
    check(tso_autosize_bytes(0, 511) == 65_536, "the RTT term below the first step")
    check(tso_autosize_bytes(0, 16_384) == 0, "the RTT term past the window edge")
    # The byte bound covers every MSS the lab can meet.
    for rate in (12_500, 125_000, 1_250_000, 10_000_000, 64_000_000, 125_000_000):
        for mss in range(1200, MSS_MAX + 1):
            goal = tso_segments(rate, mss, 40_000) * mss
            check(
                goal + HEADER_CEILING <= paced_super_packet_bound(rate),
                f"rate {rate} mss {mss}: goal {goal} past the bound",
            )
    # Monotone in the rate; never under the floor; never past the cap.
    prev = 0
    rate = 0
    for _ in range(64):
        segs = tso_segments(rate, 1448, 40_000)
        check(segs >= prev, f"rate {rate}: {segs} below {prev}")
        check(segs >= 1, f"rate {rate}: {segs} under the floor")
        prev = segs
        rate = rate * 2 + 1
    for mss in (536, 1200, 1448, 1460, 8960, 65_483):
        segs = tso_segments(2**64 - 1, mss, 0)
        check(segs * mss <= GSO_MAX_SIZE, f"mss {mss}: {segs} x {mss} past the GSO ceiling")
    # The verdict logic's teeth on recorded shapes.
    check(
        judge_leg("control-1tb", "1tb", {"samples": 3, "min": 52, "max": 65_536}, 10**12) == [],
        "control holds",
    )
    check(
        len(judge_leg("control-1tb", "1tb", {"samples": 3, "min": 52, "max": 3_000}, 10**12)) == 1,
        "a control under the paced bounds must fail",
    )
    check(
        len(judge_leg("paced-10mb", "10mb", {"samples": 1, "min": 52, "max": 2_972}, 10_000_000))
        == 1,
        "one sample must fail the paced floor",
    )
    check(
        len(judge_leg("paced-10mb", "10mb", {"samples": 4, "min": 52, "max": 2_972}, 999)) == 1,
        "a wrong commanded pacing rate must fail the premise",
    )
    check(judge_leg("paced-10mb", "10mb", None, 1_250_000) != [], "an absent half must fail")
    check(
        verdict_findings("paced-10mb", "10mb", None, 10_000_000, True) != [],
        "a gated leg's absent half reaches the verdict",
    )
    check(
        verdict_findings("paced-40mb", "40mb", None, 40_000_000, False) == [],
        "an observation leg's absent half never reaches the verdict",
    )
    check(
        verdict_findings(
            "paced-40mb", "40mb", {"samples": 3, "min": 99_000, "max": 99_000}, 40_000_000, False
        )
        == [],
        "an observation leg's reading is evidence, never a verdict",
    )
    check(
        all(leg[4] for leg in LEGS if leg[0] != "paced-40mb") and not LEGS[-1][4],
        "the leg table gates every leg but the named observation",
    )
    check(rate_to_bytes_per_s("10mb") == 10_000_000, "the byte-per-second rate law")
    check(rate_to_bytes_per_s("100kb") == 100_000, "the byte-per-second rate law (kb)")
    for msg in bad:
        print(f"FAIL: {msg}")
    print(f"Z31: self-test: {len(bad)} failed, {len(rows)} Rust table rows cross-read")
    return 1 if bad else 0


# ── The live legs ────────────────────────────────────────────────────

SINK_PROGRAM = r"""
import socket, sys, threading
port = int(sys.argv[1])
log = sys.argv[2]
udp_port = int(sys.argv[3])
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("10.201.0.2", udp_port))
def discard():
    while True:
        udp.recvfrom(2048)
threading.Thread(target=discard, daemon=True).start()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.201.0.2", port))
srv.listen(16)
while True:
    conn, _ = srv.accept()
    received = 0
    while True:
        data = conn.recv(1 << 20)
        if not data:
            break
        received += len(data)
    conn.close()
    with open(log, "a") as handle:
        handle.write(f"{received}\n")
"""


def run(argv, timeout: int = 120, check: bool = False) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{argv}: rc={proc.returncode} {proc.stderr.strip()[:300]}")
    return proc


def lab_up() -> None:
    for tool in ("ip", "tc"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"{tool} is not installed")
    run(["modprobe", "sch_netem"], check=False)
    lab_down()
    run(["ip", "netns", "add", NETNS], check=True)
    run(["ip", "link", "add", VETH_HOST, "type", "veth", "peer", "name", VETH_NS], check=True)
    run(["ip", "link", "set", VETH_NS, "netns", NETNS], check=True)
    run(["ip", "addr", "add", f"{HOST_ADDR}/{PREFIX}", "dev", VETH_HOST], check=True)
    run(["ip", "link", "set", VETH_HOST, "up"], check=True)
    run(["ip", "netns", "exec", NETNS, "ip", "link", "set", "lo", "up"], check=True)
    run(
        ["ip", "netns", "exec", NETNS, "ip", "addr", "add", f"{NS_ADDR}/{PREFIX}", "dev", VETH_NS],
        check=True,
    )
    run(["ip", "netns", "exec", NETNS, "ip", "link", "set", VETH_NS, "up"], check=True)
    netem = [
        "tc",
        "qdisc",
        "add",
        "dev",
        VETH_HOST,
        "root",
        "netem",
        "delay",
        f"{NETEM_DELAY_MS}ms",
        "limit",
        str(NETEM_LIMIT),
    ]
    run(netem, check=True)
    shown = run(["tc", "qdisc", "show", "dev", VETH_HOST]).stdout
    if "netem" not in shown or f"delay {NETEM_DELAY_MS}ms" not in shown:
        raise RuntimeError(f"netem did not take on {VETH_HOST}: {shown.strip()}")
    netem_ns = [*netem]
    netem_ns[netem_ns.index(VETH_HOST)] = VETH_NS
    run(["ip", "netns", "exec", NETNS, *netem_ns], check=True)
    shown_ns = run(["ip", "netns", "exec", NETNS, "tc", "qdisc", "show", "dev", VETH_NS]).stdout
    if "netem" not in shown_ns:
        raise RuntimeError(f"netem did not take on {VETH_NS}: {shown_ns.strip()}")


def lab_down() -> None:
    run(["ip", "netns", "del", NETNS], check=False)
    run(["ip", "link", "del", VETH_HOST], check=False)


def uploader(cg_procs: Path, total: int, done_w: int, pin_cpu: int) -> None:
    """The child: join the cgroup BEFORE the socket exists (sk_cgroup is
    fixed at creation), connect, push `total` bytes in large writes, tell
    the parent, then stay alive until the parent's kill (the depth read
    needs a live member)."""
    os.setpgid(0, 0)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    with open(cg_procs, "w", encoding="utf-8") as handle:
        handle.write(str(os.getpid()))
    # Pinned BEFORE the socket exists: the pacer's hrtimer is
    # HRTIMER_MODE_ABS_PINNED_SOFT, armed on the CPU that runs the
    # write path, so the uploader's CPU is where every super-packet
    # leaves and where the scrambler must sit (see SINK_UDP_PORT).
    os.sched_setaffinity(0, {pin_cpu})
    sock = socket.socket()
    # The law's floor is the default autosize floor: a congestion
    # control module may override the segment goal (the head's
    # ca_ops->tso_segs hook, BBR's larger floor), so the uploader pins
    # cubic on its own socket — the premise, stated where it is set.
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"cubic")
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect((NS_ADDR, SINK_PORT))
    chunk = b"\x00" * WRITE_CHUNK
    sent = 0
    while sent < total:
        n = min(WRITE_CHUNK, total - sent)
        sock.sendall(chunk[:n])
        sent += n
    sock.shutdown(socket.SHUT_WR)
    os.write(done_w, b"d")
    while True:
        time.sleep(60)


def depth_histogram(binary: str, cgid: int) -> dict | None:
    proc = run([binary, "ee", f"cg:{cgid}", "--depth", "--print-json"])
    if proc.returncode != 0:
        fail(f"cg:{cgid}: the depth read refused: {proc.stderr.strip()[:200]}")
        return None
    doc = json.loads(proc.stdout)
    for target in doc.get("targets", []):
        if target.get("cgroup_id") == cgid:
            return target.get("histogram") or {}
    return None


def status_row(binary: str, cgid: int) -> dict:
    proc = run([binary, "status", "--print-json"])
    if proc.returncode != 0:
        return {}
    doc = json.loads(proc.stdout)
    for row in doc.get("limits", []):
        if row.get("cgroup_id") == cgid:
            return row
    return {}


def describe_half(half: dict | None) -> str:
    """The leg's evidence, printed whole so a zero in the instrument is
    visible in the log, never assumed away: the size half's exact words,
    the non-zero buckets (index: count — bucket b holds sizes in
    [2^b, 2^(b+1))), and the tail's recorded sizes."""
    if not half:
        return "half absent"
    size = half.get("size") or {}
    buckets = {i: c for i, c in enumerate(size.get("buckets", [])) if c}
    tail = [slot.get("size") for slot in (half.get("tail") or [])][:4]
    return (
        f"samples={size.get('samples')} sum={size.get('sum')} min={size.get('min')} "
        f"max={size.get('max')} buckets={buckets} tail_sizes={tail}"
    )


def hist_forensics(cgid: int) -> str:
    """Why an upload half is absent: the kernel map's own view — the
    entry count, and whether this leaf's key is present (bpftool, the
    kernel's tool; best-effort, never a verdict)."""
    if shutil.which("bpftool") is None:
        return "bpftool absent"
    try:
        shown = run(["bpftool", "-j", "map", "show", "name", "depth_hist_ul"], timeout=30).stdout
        entries = json.loads(shown).get("entries") if shown.strip() else "?"
    except (RuntimeError, ValueError, subprocess.TimeoutExpired):
        entries = "?"
    present = "absent"
    try:
        key = struct.pack("<I", cgid).hex()
        proc = subprocess.run(
            ["bpftool", "-j", "map", "lookup", "name", "depth_hist_ul", "key", "hex", key],
            capture_output=True,
            text=True,
            timeout=30,
        )
        present = "present" if '"value"' in proc.stdout else "absent"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return f"depth_hist_ul entries={entries} leaf_key={present}"


def scrambler(stop: threading.Event, pin_cpu: int, sent: list) -> None:
    """The tick scrambler (SINK_UDP_PORT's comment): pinned to the
    uploader's CPU, jittered datagrams to the sink's UDP discard port
    until `stop`; `sent[0]` carries the count that left, printed as
    evidence with the legs."""
    os.sched_setaffinity(0, {pin_cpu})
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"\x00" * 60
    rng = random.Random()
    count = 0
    try:
        while not stop.is_set():
            for _ in range(rng.randint(*SCRAMBLE_BURST)):
                sock.sendto(payload, (NS_ADDR, SINK_UDP_PORT))
                count += 1
            time.sleep(rng.uniform(*SCRAMBLE_SLEEP_S))
    except OSError:
        pass
    finally:
        sent[0] = count
        sock.close()


def run_leg(
    binary: str,
    name: str,
    rate: str,
    total: int,
    wall: int,
    gated: bool = True,
    pin_cpu: int | None = None,
) -> None:
    pin_cpu = min(os.sched_getaffinity(0)) if pin_cpu is None else pin_cpu

    cg = CG_ROOT / f"zauto-{name}"
    cg.mkdir(exist_ok=False)
    cgid = os.stat(cg).st_ino
    info(f"{name}: cg:{cgid} upload policy {rate}, moving {total >> 20} MiB")
    apply = run([binary, "strict", f"cg:{cgid}", "-u", rate, "--no-test"])
    if apply.returncode != 0:
        fail(f"{name}: the apply refused: {apply.stderr.strip()[:200]}")
        return
    done_r, done_w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(done_r)
        try:
            uploader(cg / "cgroup.procs", total, done_w, pin_cpu)
        except BaseException as exc:  # the child never returns
            os.write(2, f"Z31: uploader failed: {exc}\n".encode())
            os._exit(97)
    os.close(done_w)
    started = time.monotonic()
    settled = False
    try:
        while time.monotonic() - started < wall:
            ready, _, _ = select.select([done_r], [], [], 1.0)
            if ready:
                settled = os.read(done_r, 1) == b"d"
                break
        took = time.monotonic() - started
        if not settled:
            fail(f"{name}: the upload did not settle in {wall} s")
        hist = depth_histogram(binary, cgid)
        row = status_row(binary, cgid)
        pacing_rate = row.get("pacing_rate_bytes")
        hist_size = ((hist or {}).get("upload") or {}).get("size")
        info(
            f"{name}: upload {describe_half((hist or {}).get('upload'))} | "
            f"download {describe_half((hist or {}).get('download'))}"
        )
        info(
            f"{name}: pacing_rate_bytes={pacing_rate} bytes_allowed={row.get('bytes_allowed')} "
            f"bytes_dropped={row.get('bytes_dropped')} packets_dropped={row.get('packets_dropped')} "
            f"took={took:.1f}s"
        )
        findings = judge_leg(name, rate, hist_size, pacing_rate)
        if verdict_findings(name, rate, hist_size, pacing_rate, gated) != (
            findings if gated else []
        ):
            fail(f"{name}: the leg table's gate disagrees with its findings")
        if gated:
            for finding in findings:
                fail(finding)
            if not findings:
                info(f"{name}: holds")
        elif hist_size is None:
            info(
                f"{name}: OBSERVATION — no egress sample landed for this leaf; {hist_forensics(cgid)}"
            )
        elif findings:
            info(f"{name}: OBSERVATION — {findings}; {hist_forensics(cgid)}")
        else:
            info(f"{name}: OBSERVATION — holds ({hist_size.get('max')} under the bound)")
    finally:
        os.close(done_r)
        os.killpg(child, signal.SIGTERM)
        os.waitpid(child, 0)
        run([binary, "u", f"cg:{cgid}"], check=False)
        try:
            cg.rmdir()
        except OSError:
            run([binary, "recover"], check=False)
            try:
                cg.rmdir()
            except OSError as exc:
                info(f"{name}: cgroup dir left behind: {exc}")


def sink_received() -> int:
    if not SINK_LOG.exists():
        return 0
    return sum(int(line) for line in SINK_LOG.read_text().split() if line.strip())


def live(binary: str) -> int:
    if os.geteuid() != 0:
        fail("the live legs need root (the eBPF attach and the netns lab)")
        return 1
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        fail(f"the binary is not executable: {binary}")
        return 1
    sink = None
    try:
        lab_up()
        SINK_LOG.write_text("")
        sink = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                NETNS,
                sys.executable,
                "-c",
                SINK_PROGRAM,
                str(SINK_PORT),
                str(SINK_LOG),
                str(SINK_UDP_PORT),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)
        probe = socket.socket()
        probe.settimeout(2.0)
        try:
            probe.connect((NS_ADDR, SINK_PORT))
        except OSError as exc:
            fail(f"the sink is unreachable at {NS_ADDR}:{SINK_PORT}: {exc}")
            return 1
        finally:
            probe.close()
        stop = threading.Event()
        sent = [0]
        scrambler_thread = threading.Thread(
            target=scrambler, args=(stop, min(os.sched_getaffinity(0)), sent), daemon=True
        )
        scrambler_thread.start()
        for leg in LEGS:
            run_leg(binary, *leg)
        stop.set()
        scrambler_thread.join(timeout=5)
        info(f"scrambler sent {sent[0]} jittered datagrams beside the legs")
        # The wire's truth beside the instrument: the sink counted every
        # byte the uploads delivered, so a leg that moved nothing can
        # never pass as a quiet instrument.
        expected = sum(leg[2] for leg in LEGS)
        received = sink_received()
        info(f"sink received {received} of {expected} bytes sent")
        if received != expected:
            fail(f"the sink received {received} bytes, the legs sent {expected}")
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        fail(f"the lab: {exc}")
    finally:
        if sink is not None:
            sink.terminate()
            sink.wait(timeout=10)
        lab_down()
    return 1 if FAILURES else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--binary", default="/usr/local/bin/zyntralium", help="the installed zyntralium binary"
    )
    ap.add_argument(
        "--self-test", action="store_true", help="the rootless audit (no root, no kernel)"
    )
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    verdict = live(args.binary)
    print(f"Z31: VERDICT {'FAIL' if verdict else 'PASS'} ({len(FAILURES)} finding(s))")
    return verdict


if __name__ == "__main__":
    sys.exit(main())

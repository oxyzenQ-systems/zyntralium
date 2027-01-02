<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# The zyntralium Innovation Ledger

This page records the research and innovations that define zyntralium's
enforcement core. It is the result of the owner's own thinking and
design research, conducted together with AI, in October 2026 —
written simple on purpose, so a new maintainer (or a curious
competitor) can learn the whole engine in one sitting. Each entry
names the problem it kills, the mechanism in one breath, and the
file where the truth lives. The canonical version-by-version history
is `ebpf/src/schema.rs`; this page is the map, not the ledger.

One law runs through everything below: **no daemon, no config file,
no agent** — every mechanism lives in the eBPF datapath or in a
one-shot CLI run, and the kernel state is the only truth. The pure
cores (`mmspa.rs`, `drr.rs`, `math.rs`, `ecn.rs`, `quic.rs`,
`rate_ring.rs`, ...) are `core`-only files compiled into BOTH the
kernel object and the userspace test tree, so every law below is
pinned by rootless unit tests, not by hope.

## The engine, named

The core these fourteen compose has a name (NIGHT-improve-68):
**the oQs-ZADC engine** — the zyntralium enforcement core, the
heart of the oQs-ZADC architecture. The architecture is the
body (pure eBPF, one hooking layer, no daemon); the engine is the
heart (the verdict path that body exists to run). The naming keeps
the family's one law — one identity, one name, many engines:
cosmostrix's diff-based renderer (its `cosmic_dragon_engine`
module path) is the lineage **the oQs-ZADC render engine** ports
(`src/terminal/diff.rs`), and this engine, the family's
default, is the one that counts bytes. The canonical definition:

> **the oQs-ZADC engine** — the zyntralium enforcement core: the
> six-layer verdict path that turns a binary allow/drop hook into a
> smooth shaper. MMSPA resolves which budget owns a packet (subtree
> truth); the token pool refills with sub-byte precision, SMP-safe,
> false drops of affordable packets kept off the measured burst
> window (the extreme many-CPU residue errs to drop, never
> over-allow); DRR shares it fair across processes (learned-share,
> starvation killed); CAKE-shaped flow buckets keep the quiet flow's
> latency; QUIC-aware attribution restores the fair unit for HTTP/3;
> and the ECN-first debt law converts the would-be drop into a CE
> mark the sender converges on without losing a packet — debt paid
> from the stream's own tokens, so the aggregate stays exactly
> `rate × t + burst + 64 KiB` under every adversarial shape. A
> policer with a shaper's manners: the first verdict-only engine
> that polices smooth.

The honest edge is written into the definition on purpose: the
smooth lane is the ECT lane. Non-ECT traffic still meets the drop
when the burst is spent — that is the physics of a verdict-only
hook, damped by the burst allowance and the GSO admit floor, never
hidden. "Polices smooth" is exact for the lane that can hear the
signal, and the ledger never pretends otherwise.

## The arc above the engine

The fourteen scales, the heart they beat with (MMSPA and DRR), the
eyes that watch (the lazy camera and bypass detection), and the
claws that grip the kernel (the eBPF objects and their loaders)
compose one whole with its own name (the arc consolidation,
2026-11-03): **the oQs-ZADC arc** — the official umbrella for
zyntralium's entire architectural stack. Where this page is the
per-scale ledger and the architecture doc is the body, the arc is
the whole estate: the canonical index, the estate map (Scales,
Heart, Eyes, Claws), and the owner's quota-saver roadmap all
live in [OQS_ZADC_ARC.md](OQS_ZADC_ARC.md). When a doc,
a license, or a roadmap says "the oQs-ZADC arc", it means
everything the entries below detail.

## The fourteen, in dependency order

**1. MMSPA — Multi-Micro Sub-Process Aware** (`ebpf/src/mmspa.rs`).
The subtree hole: a policy written for cgroup A must
police A AND every descendant socket (A/**), sharing one token
budget — a socket born in a child cgroup that did not exist at apply
time must not escape. The walk resolves the policy through
ancestor levels in the BPF program itself, with generation-stamped
memos so a fresh budget never inherits a stale one. Found live by
the owner (a 100kb cgroup's subprocess downloading >1mbps), closed
in the datapath.

**2. Fair-Shared Bucket — DRR inside MMSPA** (`ebpf/src/drr.rs`,
schema v13). When several processes share one limited cgroup, FCFS
lets one loud subprocess starve its siblings. The shared budget is
handed out Deficit-Round-Robin: each member draws a bounded quantum,
unused quantum carries forward, and the aggregate stays exactly the
policy. The starvation shape (one subprocess at ~100%, siblings at
~0%) becomes bounded shares.

**3. CAKE-style flow isolation inside the cgroup** (`ebpf/src/cake_flow.rs`,
`drr_flow*.rs`, schema v20). The same fairness problem one level
down: two flows inside ONE cgroup (a download and an SSH session)
still strangle each other under a single bucket. Flows are isolated
per-connection and scheduled flow-fair, the CAKE insight carried
into a cgroup policer — the quiet flow keeps its latency while the
bulk flow eats its own share.

**4. Per-socket limiting — beyond the cgroup** (schema v15,
`--per-socket`). The cgroup is the unit, but sometimes the promise
is per-CONNECTION: each socket gets its own bucket, keyed by
`bpf_get_socket_cookie`, attributed with no tracepoint. A group
policy remains the shared-budget answer; the option opts a row into
individual budgets when that is the honest shape.

**5. QUIC-aware attribution** (`ebpf/src/quic.rs`, schema v22).
QUIC (HTTP/3) multiplexes every connection of a session over ONE
UDP socket — so the socket cookie the per-socket and flow lanes
keyed by collapsed all of a browser's QUIC connections into one
bucket. When the QUIC header carries a finer truth (the connection
id), the lanes key by CID instead; short-header CID length is
learned, never guessed. The refusal is documented, never silent.

**6. ECN-first policing** (`ebpf/src/ecn.rs`, schema v19; the CE
ledger, schema v26). A policer that can mark instead of drop
should: an ECT-capable packet over budget is delivered CE-marked
and its bytes charge a debt word the budget's own refills pay
back — the sender backs off at the transport layer instead of
paying retransmits. Non-ECT traffic refuses the helper and drops
exactly as before. Debt is keyed by generation-prefixed budget,
so no fresh budget inherits a predecessor's debt. The v26 ledger
(night-spark-4, the quota saver's Layer 2) makes the lane's own
truth readable: `book_rescue` books every delivered CE-marked
packet into `ce_marked_packets` / `ce_marked_bytes` at the exact
spot the drop booking moves to the allowed column — a refused mark
(non-ECT, a debt at its cap) never reaches the words — and `status
--print-json` names the pair on every limit row, so convergence is
measurable. Rootless pins: `ecn_tests.rs`, `ecn_socket_tests.rs`,
the v26 layout/JSON pins in the display and types suites; live
proof: `scripts/bench/ecn-probe.sh` (the cgroup UDP legs witnessed
by the receiver's IP_RECVTOS cmsg, the non-ECT control leg, the
ledger cross-check, the tcpdump egress witness, the internet TCP
leg, the QUIC leg).

**7. Guaranteed minimum** (`src/commands/guarantee.rs`,
`ebpf/src/drr_guarantee.rs`, schema v24). A rate cap with no floor
lets the fair scheduler hand a busy sibling everything: the
guarantee bracket (`--floor` / `--ceil`) writes a minimum the DRR
draw honors before any contention. Validated against the resolved
rates BEFORE the root ask — a contradictory bracket surfaces its
wording with the numbers it would have policed.

**8. In-kernel time-series ring** (`ebpf/src/rate_ring.rs`,
schema v14). Userspace rate math differentiates two counter
snapshots — miss a sample and the peak between them is averaged
away. The kernel keeps the last eight one-second windows per
policed cgroup per direction, so the SHAPE of a target's traffic
survives between polls. The honesty contract: the ring is a
monitor, the ledger is the truth — the ring never invents bytes.

**9. Self-proving enforcement** (`src/commands/probe.rs`,
`--no-test` to skip). "Applied" is a claim; "VERIFIED" is a
measurement. After an apply, the probe runs its own traffic through
the live policy and reads the verdict from the enforcement ledger —
the tool proves its own enforcement instead of trusting the write.
The lock's scope is the apply, never the probe.

**10. Bypass detection, shadow mode** (`src/ebpf/bypass.rs`, rides
`eagle-eyes`). Limits police the cgroup hooks; traffic that exits
through an interface the hooks never see (a VPN, a raw socket
escape) is invisible to the counters. The shadow audit compares the
window's interface-level deltas against what the hooks booked and
flags the gap — detection only, named honestly, with floors that
keep ARP and header noise from crying wolf.

**11. Container-native resolution** (`src/ebpf/identity/container/`,
`docker://nginx`, `k8s://prod/web-abc`). Containers are not a
separate feature — a container reference is just another way to
NAME a cgroup. The URI resolves to the workload's cgroup id through
the docker Engine API or the kubelet, read-only, and every
downstream surface is the same single-lane machinery.

**12. Atomic multi-target with rollback** (`src/ebpf/limiter/atomic.rs`).
A `::` list applies whole or fails whole: pre-flight resolution of
every segment, then a group write whose mutation ledger restores
each policy to its pre-apply value on any mid-flight failure. The
sweep lane (`--all`) deliberately stays best-effort — its target
list is a snapshot of live apps, and an app exiting must not abort
the fleet.

**13. Time-windowed policies, CLI-only** (`--during`, schema v23;
the boot clock since schema v38, night-frontier-Z31 / D34).
"Block the kid's laptop at bedtime, lift it at dawn" with no daemon
to keep alive: the window rides the policy row itself, translated
into the kernel's boot clock at write time (monotonic time PLUS the
suspend total) so NTP slew and manual `date -s` cannot move an
expiry — and, since v38, so a host that sleeps cannot stretch the
span by the slept time either (the v23 residue, closed). The grammar is one shape
(a span from the apply instant); legacy rows are honored forever.
Scripts read the expiry straight off `status --print-json`:
`limits[].window` carries the state vocabulary and the span's wall
instants (`end_wall_ns` is the expiry, ns since epoch), and is
honestly absent on windowless rows.

**14. RECWN receive-window control** (schema v25, night-spark-2 —
the quota saver's Layer 1). The owner's coined name for the
receive-window lane: a policed cgroup's own sockets advertise a
window shaped like the policy's bandwidth-delay product (rate x
200 ms delivery-cadence estimate — raised from the briefed 50 ms
by the live E2E evidence, the scale-14 entry below names why —
clamped to [2 x MSS, 1 MiB]), so the remote TCP
sender holds its in-flight bytes down BEFORE the ingress link
bills them — the one knob that answers README limitation #15's
physics (a dropped download saves no quota; a slowed sender does).
The lane rides the limiter object's first sock_ops program
(`zyntralium_recwn`, attached at the cgroup root beside the two
enforcement hooks) and one pinned socket-local hint map. Two
kernel truths shaped the build, both verified against v5.15
source: the `BPF_SOCK_OPS_RWND_INIT` return value is an MSS
multiplier where 0 is the OS default (returning the sketched
"1 for default" would have clamped every unpoliced socket on the
machine to one segment — the program answers 0 and
`bpf_setsockopt(SO_RCVBUF)` carries the clamp byte-exactly), and
sock_ops on every kernel the floor covers cannot resolve its own
cgroup (`bpf_get_current_cgroup_id` is absent from
`sock_ops_func_proto` on the 5.15 and 6.6 sources alike)
— so the ingress enforcement hook, which resolves every packet's
socket cgroup exactly, primes the socket-local hint on the policed
path (one sk_storage lookup, steady state no write), and the
program reads it back at the connection callbacks. Active connecters — the
download-quota case — clamp at establishment; rate changes
re-apply within one RTT on sockets whose establishment armed the
RTT_CB flag; the unpoliced majority pays nothing. The status
surfaces carry the owner-defined schema:
`status --print-json` reports the top-level `recwn_limits`
object (`enabled`, `window_bytes` — the binding window across
active download policies, `rtt_estimate_us`), and the human table
prints the lane's subordinate line. Rootless pins:
`recwn_tests.rs` (the law's clamp table and the userspace-twin
parity); live proof: `scripts/bench/recwn-probe.sh` (the owner's
verification recipe — 100 kb/s apply, a curl child in the cgroup,
`ss -ti` clamp evidence, the throughput band, retransmits near
zero). night-T-3 (schema v31) closed the section's documented
Layer-1+ trade — the honest clamp: the hint row carries the
policy's download rate now, and the sock_ops program derives the
window per callback as `rate x max(measured srtt, 200 ms)` — the
srtt read straight from the sock_ops context
(`bpf_sock_ops.srtt_us`, microseconds << 3, v4.16+), no new
helper, no new map, no userspace involvement. In landing, the 200
ms constant re-framed from RTT guess to the receiver's
window-update CADENCE floor the live evidence had measured (the
delayed-ACK band at 145-160 ms, topping at 200 ms): every short
link and every unmeasured socket answers the exact v25 window byte
for byte, a link longer than the band — the satellite class the
fixed floor under-admitted at `rate x 200 ms` — derives its true
pipe, and the [2 x MSS, 1 MiB] band, the status schema stay exactly as
they were. night-T-4 (schema v32) landed the migration that
night-T-3 deferred — the sk-storage architectural deepening: the
hint left the cookie-keyed LRU-4096 world for
`BPF_MAP_TYPE_SK_STORAGE`, the row hanging off the kernel's own
`struct sock` (`bpf_sk_storage_get`, the `#[btf_map]` .maps
section, `BPF_F_NO_PREALLOC`). The row pairs the policy rate with
the MMSPA GENERATION the prime ran under, and every callback
compares it against the live generation — the generation belt
REPLACES the removal sweep (the flush lanes retired; the sweep's
enumeration problem dissolves because nothing needs enumerating
anymore). The kernel floor carries it — `cg_skb_func_proto` and
`sock_ops_func_proto` both list `bpf_sk_storage_get/delete` since
v5.9 (verified v5.13 + v5.15 net/core/filter.c), the helper's own
`sk_fullsock` guard answers NULL on request/timewait socks (the
same miss posture the cookie-0 skip was) — and the gains are the
brief's own: no hash to pay at the callback (one list walk on the
socket's local-storage chain), no LRU cap to fake-evict a live
connection under, no cookie-reuse ambiguity, rows die with the
socket (kernel GC, no aging lane), and a policy removal heals on
the very FIRST callback — the v25 removal blind spot is closed,
not swept. What did NOT move and why: a sock_ops hint row is
genuine socket-identity state (the setsockopt lands on THE socket
the row hangs off), while the other cookie-keyed maps key finer
or coarser identities — `quic_cid_hint` keys the per-CONVERSATION
CID geometry (a QUIC connection migrates across sockets;
sk_storage would break the multiplexing budget the v22 promise
restored), the `ecn_debt` words key the per-BUDGET identity, the
cake/drr flow maps key the scheduler's own flow identities — each
stays a hash map with its own aging law.

Scope the "rows die with the socket" gain honestly (night-frontier
hardening, the live session's ghost-row find): it names the HINT
rows — the RECWN and pacing sk_storage rows the kernel frees at sock
destruction. The POLICY rows (the cgroup-keyed limit rows the status
table prints) are a different class: they have no kernel-side GC,
and their retirement is deliberately fail-closed — the zombie belt
reclaims a row only when the cgroupfs census PROVES the directory
gone (a systemd scope can outlive its members for seconds, and a
held row still enforces, the "enforcement preserved over
bookkeeping" law). A row that outlived its members renders marked —
`cg:14696 (no live member)` in the table and the JSON label alike,
never a bare cg: id that reads like a healthy limit — and `zyntralium
recover` owns the manual sweep. The claim was always true for the
rows it described; this note names the boundary so a reader cannot
stretch it over the rows it never described.

**15. Egress socket pacing** (schema v27, night-spark-5 — the
quota saver's Layer 3). The egress twin of the receive-window
lane: a policed cgroup's UPLOAD policy is pinned onto its TCP
sockets as `SO_MAX_PACING_RATE` (SOL_SOCKET option 47, the rate
in bytes per second) by the object's second sock_ops program
(`zyntralium_pace`, the loader's fourth program/link pair beside the
two enforcement hooks and the RECWN twin) plus one pinned
socket-local hint map (`pace_socket_hint`, the
`recwn_socket_hint` posture — sk-storage since night-T-4's
schema v32, the recwn twin's migration verbatim). The kernel's own TCP pacer then
spaces the outgoing stream at the policy's byte rate BEFORE the
link bills the bytes — no tc, no fq, no nftables anywhere: the
stack's internal pacer (net/ipv4/tcp_output.c's
tcp_internal_pacing on every kernel the floor covers) hrtimer-limits the write
path while no pacing qdisc claims the socket, so upload quota is
saved without a loss event (no over-budget burst, no drop, no CE
mark). The ceiling the lane pins is a hard one (the stack clamps its
own pacing rate by it on every ACK) and it also sizes the super-packet
the egress hook sees from the paced socket — the autosize law
(night-frontier-Z31, D33, the section below): on a long path the
budget's +64 KiB slack collapses on this lane to about one
millisecond of the policy's own rate, floored at two segments. The
attribution rides the same architecture Layer 1
proved: the egress hook primes the cookie hint on the policed
path (sock_ops still cannot resolve its own cgroup on any kernel
the floor covers — the 5.15-era and 6.6 sock_ops helper sets
alike), active connecters pace from establishment (the SYN's
egress primes the cookie before ACTIVE_ESTABLISHED_CB dispatches
— the un-paced exposure is the handshake itself), rate changes
re-apply within one RTT on sockets whose establishment armed the
RTT_CB flag, and a policy removal heals on the very first callback (the
generation belt — the sweep night-T-3's doc carried retired with
schema v32). The
pure law (`ebpf/src/pace.rs pacing_decision`) is pinned
rootlessly by `pace_tests.rs` — the simulated sock_ops call
shapes and the exact rate the wiring hands `bpf_setsockopt`.
`status --print-json` names `limits[].pacing_rate_bytes` (the
lane's commanded value — absent on upload-less and blocked rows,
never a fabricated zero) and the human table prints the Upload
Pacing subordinate line; live proof:
`scripts/bench/edt-probe.sh` (100 kb/s apply, the uploader joined
the recwn way — fork, join cgroup.procs, execv, `ss -tip` scoped
to its own pid reading the pacer at the policy's own rate, the
throttle band, the ledger's dropped counters moving zero). The
documented residue: the sock_ops dispatch is TCP-only by
construction (every `tcp_call_bpf` call site lives in TCP code)
— QUIC paces itself (RFC 9000) and the policer remains UDP's
enforcement lane.

**16. netns:// and iface:// native targeting** (night-netns-1 +
night-T-2 — the five-frontier review's #4, both halves landed: the
netns lane first, its iface twin once the VRF physics was pinned).
The third workload URI (`src/ebpf/identity/container/netns.rs`,
`netns://sandbox`): a named network namespace (the
`ip netns add <name>` family) resolves through its member
processes to the ONE workload cgroup living in it. The handle's
nsfs inode is matched against every `/proc/<pid>/ns/net` link —
the namespace is read, never entered, and no eBPF changed. A
namespace spanning two or more cgroups refuses with them named:
`ip netns exec` leaves the exec'd process in the caller's
cgroup, and a URI target can starve the workload, never a
host-side cgroup the operator shares — the direct `cg:<id>`
route is the honest door there. Volatility is stated, not
hidden: namespace names are host-local and their inodes churn
across reboots; resolution reads live state at apply time, the
same contract the process-name lane owns, and the resolved
cgroup id is the durable handle. Rootless pins: `netns_tests.rs`
(the grammar arm, the ns-link parser, the verdict reduction);
live proof: `sudo zyntralium -v s netns://sandbox 500kb` (the
verbose trace names the handle, the member count, the cgroup).
The fourth URI (`src/ebpf/identity/container/iface.rs`,
`iface://red`) targets a VRF domain: `ip vrf exec` groups its
processes into the `vrf/<name>` cgroup under the cgroup2 root
(the iproute2 contract, verified against ipvrf.c's vrf_switch path
construction — and the exact `/vrf/<name>` segment its own
`ip vrf identify` reads back; the matcher pins the parent-vrf law,
refusing same-named impostors under slices or at the root), and the
resolver reads that cgroup's own `cgroup.procs` for liveness. The physics is stated, not hidden: a VRF owns a cgroup,
a plain interface does not — the plain-interface shape refuses
with `netns://` and `cg:<id>` named as the honest doors. Rootless
pins: `iface_tests.rs` (the grammar arm, the parent-vrf law); live
proof: `sudo zyntralium -v s iface://red 2mb`; CI proof: the
Supermassive Container E2E netns/iface legs (a real namespace and
a real VRF domain resolving and enforcing on a real runner
kernel).

**17. The depth histogram — the sampled distribution** (`ebpf/src/hist.rs`,
schema v34, night-frontier-2B). The observability hole: `--depth`
answered WHAT a cgroup is and WHAT moved its window, but not the SHAPE
of the traffic — a limiter that smooths bursts shows its subjects only
as totals. Two LRU maps (`depth_hist_dl`/`depth_hist_ul`), one 512-byte
row per cgroup per direction keyed at the leaf, each a pair of 32-bucket
log2 halves: packet size in bytes, TCP srtt in microseconds. Recording
never taxes the hot path — a per-CPU sampler answers 1-in-1024 (the
unlimited majority pays one per-CPU counter tick, the sampled packet
the LRU write — the NIGHT-lts-2 law's measured frontier-2B amendment),
and the srtt half fills only from the RTT lane's own harvest (the
read-only sk-storage peek — no new helper, no CO-RE). The userspace
reads the buckets, not raw samples: bucket-bounded quantiles (the
lower bound of the first bucket whose cumulative count reaches the
quantile — a value in [2^b, 2^(b+1))) render one line per direction
in `ee --depth`, and the JSON block carries the full arrays so a
frontend recomputes what it wants. Rootless pins: the kernel's own
`hist.rs` compiles into the test tree (`test/ebpf/limiter/hist_tests.rs`
and `hist_raw_tests.rs`, the render pins in `depth_json_tests.rs`);
CI proof: the supermassive server phase's histogram leg
(night-verify-1) — a 1tb clamp (a ceiling loopback physics cannot
touch, held purely so the pin session survives the zombie sweep's
skeleton-unpinning teardown) over bulk loopback traffic driven on a
worker thread through cgroup A, the `ee --depth --print-json` read
taken MID-TRAFFIC (the depth command's liveness gate refuses a
cgroup whose members are gone — the worker is the subject's live
member) — asserted: `sample_shift` pinned at 10, the
download size half non-null with samples == sum(buckets) > 0 and
non-null quantiles. The clamp never engages — the sampler records
the unlimited-rate stream (enforce.rs ticks every packet the
cgroup-root hooks see and keys the socket's own cgroup); the upload
and srtt halves stay named-not-asserted (loopback does not
guarantee them).

**18. The histogram depth pack — the exact figures and the story**
(`ebpf/src/hist.rs`, schema v35, night-frontier-Z1). The depth hole
left after 2B: the buckets answer the SHAPE but the render's every
figure is a bucket bound — an exact min/max/mean (the words the
bounds can never say) did not exist, and a distribution without a
story cannot answer "WHICH transfer was the monster". The row grows
IN PLACE (512 → 816 bytes, no new map, no new lookup — the pressure
law: one map family, reused): six exact-aggregate words
(sum/min/max for size and srtt — sum an RMW add, min/max the
volatile check-then-store replace law over map memory, a zero-length
skb stays bucket-consistent but skips the mass words) and eight 32-byte
tail story slots (ts_ns/size/srtt_us/cookie — the worst-BY-SIZE
samples, replaced strictly, the ktime stamp written LAST so an
empty slot never reads half-filled). The story's "who" rides the
socket COOKIE — the identity userspace's walk already maps to an
endpoint — so the kernel never parses the wire and never reads a
kernel-struct offset (the no-CO-RE law's own currency); a cookie
the walk missed renders the raw cookie, never a fabricated
endpoint. ee --depth's line gains the exact mean and the worst
slot; the JSON block gains the exact aggregates beside the bounds
and the `tail` list (additive at the end, the stable scripting API
reads on). The COUNT is deliberately not a word: the buckets ARE the
count — the CI probe's own structural lesson (a second count source
under the dense fleet's 4100-leaf LRU churn read zero while its
buckets read three; "never a wrong count" is structural, not a
hope), and the tail's worst-vs-p99 law is asserted live on a CLEAN
row (the probe's two-leg pre-state read proves the row is
single-generation — no samples, no tail — before the law may fire;
the first CI lesson's "settled = 300+ samples" gate REFUTED itself
on the 2026-11-14 run: 1039 cumulative samples still carried a
storm-era 35-byte slot no single generation could hold — a settled
count is NOT a generation certificate, the row outlives every
session that touches it). The dive's
own limit, recorded honestly: the BPF_F_
MMAPABLE zero-copy read (a Z1 candidate) is IMPOSSIBLE at this
depth — the flag exists for ARRAY maps only, and the histogram's
per-cgroup attribution NEEDS the LRU keying (every cgroup on the
host is a candidate row); an ARRAY would buy zero syscalls and lose
the identity — the trench floor, mapped and documented, not
crossed. Rootless pins: the write-side words' laws in the kernel's
own test copy (`hist_tests.rs` — the sentinel-aware CAS min, the
plain CAS max, the weakest-slot replacement), the mirror's 816-byte
pin and the mean/tail read in `hist_raw_tests.rs`, the JSON wire in
`depth_json_tests.rs`; CI proof: the supermassive server phase's
histogram leg (the two-leg shape: leg one reads the live pre-state,
leg two drives the session under test) grew the Z1 assertions — the
derived count == bucket samples (the tautology pinned live), min ≤
max, the quantile ladder monotonic, mean == sum/count, the session
proof (a size half that GREW across the second leg, or a tail slot
stamped inside the leg's ktime window — the sampler demonstrably
recorded the session, whatever the loopback attribution did to the
download half), the census join scoped to the session's window (the
slots the leg wrote belong to the leg's own live connection;
pre-stage slots — dead sockets, the honest remainder — ride the
note, never the verdict), and — on a clean pre-state row — the
tail's weakest ≥ the p99 bucket's lower bound (the worst-8 ARE the
top 0.8%; the generation gate is the churn physics, named where it
cannot be asserted).

**19. The tail-aware clamp bracket — honesty from the mean to the
tail** (`src/ebpf/render/bracket_section.rs`, night-frontier-Z2,
userspace-only — no map, no kernel word, no schema bump). Dive 1
gave the depth report the cgroup's RTT distribution; the RECWN lane
(#14) clamps every owned socket's receive window by the per-socket
law (`rate x max(measured srtt, 200 ms)`). The hole between them:
the report named ONE window figure and stayed silent about whether
ONE clamp is even honest for the fleet behind the histogram — a
cgroup whose sockets ride both a local path (sub-millisecond RTT)
and a remote path (hundreds of milliseconds) cannot be served by
one receive-window value without lying to one class of them. The
bracket is the composition of the two existing features (the
value-per-line reason it ships): from the srtt half's EXACT min
word (Z1's aggregate) and the bucket-bounded p99 (the quantile
ladder), through the RECWN window law's own userspace twin, it
derives the two ends of the honest single-clamp range —
`ceiling_bytes` = BDP(min RTT), the tightest clamp that still lets
the fastest path fill its pipe (any window below it under-delivers
even the min-RTT socket); `floor_bytes` = BDP(p99 RTT), the clamp
under which the tail's paths stop filling theirs (a lower-bound
read, the p99 bucket bound's own honesty, the >= prefix admits
it) — and one new metric: the HONESTY RATIO = p99/min RTT, the one
number that grades the fleet. Ratio near 1: the paths agree, the
bracket collapses, one clamp serves (the recommendation is the
LARGER end — the pipe no measured socket under-fills; the
delivery-first pick the quota saver's own contract wants).
Ratio past ONE LOG2 OCTAVE (permille 2000 — the 32-bucket
histogram's own resolution quantum; a tail within one octave of
the min is the same path class as far as this instrument can
certify) WITH the law's ends diverged: the acceptable single-clamp
range is EMPTY and the report REFUSES — "no single clamp (mixed
local+remote paths)" — and names the per-socket door that already
exists (the traffic section's `[rtt X ±Y]` pairs, the JSON
`endpoints[].rtt_us`). The divergence clause keeps the refusal
honest at the cadence floor: when both RTTs ride sub-cadence the
law answers byte-identical windows and one clamp DOES serve — the
ratio alone cannot refuse (the floor absorbed the spread at this
rate), refusing there would be noise dressed as rigor. On Mixed
the module names NO clamp value — the refusal IS the answer; the
per-socket CLAMP (sk-storage EWMA granularity) is the Dive
ladder's -4000m rung, deferred by the owner's verdict, and the
self-auditing clamp (achieved-vs-honest-ceiling grading) the
-8000m rung beside it — this refusal is the honest door both will
open through. The verdict clause pair (octave-cross AND
ends-diverged) and the larger-end recommendation are pinned in
`test/ebpf/render/bracket_tests.rs` (absence law, cadence-floor
collapse, the inclusive 2000-permille edge, the mixed refusal's
null clamp, the additive JSON wire); the render row rides one grey
kv line under the histogram (`clamp bracket:`), download lane only
— the RECWN lane shapes receive windows, so an upload bracket
would name a clamp nothing applies. The JSON key `clamp_bracket`
rides the target object additively (the stable v11 scripting API
reads on; null on every honest absence — no samples, no live
download rate, a zero min word). Honest limits, stated: the ratio
rides the bucket-bounded p99 and is itself a lower bound (a MIXED
verdict is final — the bound already crossed the octave; a SINGLE
verdict is the octaves the bound can vouch for); the bracket is
rate-conditional (BDP semantics — a higher policy rate can split a
fleet the current rate collapses); and the histogram half can lag
its exact words by an in-flight sample (the row doc's own
coarseness — a zero min word reads as the honest absent bracket).

**20. The identity drift alarm — the URI's contract, verified per
read** (`src/ebpf/identity/drift.rs`, night-frontier-Z3,
userspace-only — no map, no kernel word, no schema bump). The
container lanes' documented contract ("the resolved cgroup id is
the durable handle, the URI is the speller") carried a blind spot:
the URI resolved ONCE, at apply time, and nothing re-checked the
handle after. `ip netns del x && ip netns add x` recreates the
namespace — a new nsfs inode, a new workload cgroup — and the
pinned policy keeps enforcing against the OLD cgroup id while
`status` shows a live-looking row; a fresh apply with the same URI
silently writes a SECOND policy; kernfs inode recycling can even
point the old row at an unrelated cgroup. The watch pointed at a
corpse, and nothing said so. The alarm pins the lane's identity AT
ATTACH — the netns handle's nsfs inode (captured from the stat the
resolution already paid, zero extra syscalls), the iface VRF
device's ifindex (a recreated VRF draws a fresh index from the
kernel's monotonic counter; a domain with no device at attach
records the 0 sentinel, the honest absence) — into
`/run/zyntralium/identity/` (tmpfs, one line-format file per URI; the
volatility class the nsfs inode itself owns, the same class the BPF
pins ride) and re-verifies with ONE stat() per read. Three mouths,
all best-effort (a warning lane never fails the visit that carries
it): ATTACH re-pins beside the writes and warns when the same
URI's identity drifted since the last apply — the re-apply that
heals the ghost also names it; READ (`zyntralium status`) prints the
STALE warning — handle gone: "STALE: netns://x is gone — policy
cg:N still enforces against the dead namespace (the watch points
at a corpse)"; changed word: "STALE: netns://x was recreated
(identity A -> B) — policy cg:N enforces against the OLD
namespace"; a probe that cannot DETERMINE (EACCES, EIO, an
untrustworthy parse — night-frontier-Z4's errno taxonomy) reads
BLIND: "BLIND: netns://x cannot be verified (Permission denied
(os error 13)) — policy cg:N keeps enforcing while the watch cannot
see the namespace" — the blind watch never claims a corpse; only
the VERIFIED absence (every probe answering ENOENT) reads is-gone —
each naming the two honest doors (re-apply to follow
the new identity, or `zyntralium u cg:N` to remove the ghost row),
the warnings riding stderr so the status frame and the JSON
contract on stdout stay byte-stable; TEARDOWN drops the pin with
the policy it describes — by URI (the recreated-identity case,
where the pin's cgroup id differs from the current resolution) or
by cgroup id (any spelling that resolves to it) — and
`unpin_all_bpf` sweeps the directory beside the retired
persistence pair's state file. A pin whose cgroup no longer holds
a policy is residue, not a watch — dropped silently, the census
sweeps' own law. Honest limits: an iface pin with the 0 sentinel
reads UNVERIFIABLE (honest silence, never a false alarm) while the
device stays absent, and a fresh ifindex the day it appears reads
recreated — appearing IS a change; the alarm verifies the identity
word only — the workload MOVED inside an unchanged namespace (a
new cgroup, same inode) is the re-apply's own act, not a drift the
alarm can see from the handle (the cgroup-id pin updates silently
on that path). The verdict reduction, the file-name law, the line
format, and the wording are pinned in
`test/ebpf/identity/drift_tests.rs` (the tempdir-driven IO round
trips included — the unpin_dir discipline, every production
wrapper a thin IDENTITY_DIR call). Dive 4's -4000m rung
(resolution transparency — the resolution CHAIN printed, not just
the answer) stays deferred by verdict; Dive 3's story family is
deferred whole (see Deferred by verdict).

**The determinism law beneath them all** (night-depth-hardening-1,
`src/ebpf/connections.rs` + `src/ebpf/identity/drift.rs` +
`test/ebpf/render/determinism_tests.rs`).
The fourteen and the twenty all render rows, and a row whose order is
not intrinsic breaks every one of them the same way: a frame diff
reads a change that never happened. The law: every output row order
is a total order the kernel never perturbs — the census's socket
rows carry the kernel inode as the final tie (the /proc table's
hash-bucket enumeration and the fd readdir order are contractual to
nobody, and both reshuffle across boots, rehashes, and distros), the
holders carry the pid, the boards carry the cgroup ID, the alarm
mouths carry the pin's uri (the STALE lines and the resolver's
ambiguity list print ascending, the readdir beneath sorted away at
the source), and no render path iterates a hash map. The
compositional pins render a permuted census through the traffic
focus, the text report, and the JSON document and require
byte-identical output — the determinism the
floor-kernel cross-distro matrix verifies on hardware, pinned in unit
form so it cannot regress between releases. The full contract lives
in STABILITY.md. The night-depth-hardening-2 sweep (2026-11-17)
re-walked the law's whole surface hunting a residual gap and
returned signed PEAK: the two display laws hold at their seats, the
session board collects into a Vec and breaks ties by cgroup ID (its
own comment names the hazard), the baseline lane's retire and panel
walks sort and dedup their u32 keys into a total order before any
output, the histogram label maps are lookup-only, the sweep cache
never reaches row order, and the remaining float seats (the
gradients, the suggestion similarity, the deep lane's ms split) are
IEEE-deterministic arithmetic formatted by Rust's own locale-free
fmt — no distro's LC_NUMERIC can bend them. The byte-shape surface
the sweep added to the standing battery (one terminal newline, no
trailing whitespace, no doubled blank line, every rootless lane)
rides night-depth-infra-1's hygiene test. No code moved; the audit
is the verdict.

**The allocation lens and the pooled composition** (night-frontier-Z4,
`src/ebpf/render.rs` + `test/ebpf/render/alloc_lens.rs`). The diff
engine's zero-alloc law (NIGHT-blade-16) covered its own half end to
end; the composition half still spent 249 heap events per busy frame
at the lens's first sight. The lens — a counting global allocator,
test-binary-only — is the proof instrument: without it every
zero-alloc claim is theater. The pool is the law: the composers pop
capacity-warm, bytes-free strings (`pooled_line` clears on pop — the
deep-layout pins caught a composer inheriting a previous line's
bytes and the fix landed before the commit did), the monitor's REAL
loop returns the frame's spent lines after the diff engine's swap,
and the ladders gained into-twins (one ladder per contract, the
owned form its first consumer — format_bytes/format_bytes_wide/
format_count/fit_to_width, the color wrappers' paint_in_place, the
rate and label cells). The ranked rows, their labels, the header,
the title core, and the grey detail fitting render allocation-free;
the lens pins the measured floor in the A/B harness's own test —
164 heap events, down from 249 — with the named remainder (the
border wrap's per-row pair, the footer's owned-Vec builders, the
detail tree's contracts, title_bar's internals) enumerated beside
the assert: a frame allocating above the floor fails the battery,
and closing a named site lowers the floor in the same commit. That
is the staged ladder NIGHT-blade-16 rode — stage 2 opens when the
next allocation rung is worth its churn. The proof the law holds is
the battery's own history: the pins failed twice while this landed
(the inheritance bug, a lost cell spacer) and the raw-frame capture
diffed byte-identical before the commit rode.

**The per-helper capability ladder** (night-frontier-Z5,
`src/ebpf/helper_ladder.rs` + `src/ebpf/host_caps.rs`). The floor
law is one gate — at or above the documented floor (6.6.0 since
night-before-newyear-1; 5.15.0 before it) the attach proceeds, below it
everything is refused — and its guarantee was folklore: "the modern
helper set" named nowhere itemized. The ladder makes the folklore a
table: one rung per eBPF fact the two embedded objects consume,
eight helper calls (skb_load_bytes 4.5, get_socket_cookie 4.12,
setsockopt 4.13, skb_cgroup_id 4.18, skb_ancestor_cgroup_id 4.19,
skb_ecn_set_ce 5.1, sk_storage_get 5.2, ktime_get_boot_ns 5.8 — the
clock rung since night-frontier-Z31 / schema v38, replacing the
monotonic ktime_get_ns row no object reads anymore) and two shape
rungs (bpf_link 5.7, bpf_atomic_64 5.12), each
versioned from the canonical introducing commits, the rows climbing
since-ascending with the top rung one below the floor — every rung
is met BY CONSTRUCTION on any kernel the floor admits, the itemized
proof. Three surfaces ride one table: the shape facts derive from
it by name (the hardcoded 5.7/5.12/5.1 thresholds retired, the
pre-existing release-by-release pin passing unchanged —
byte-identical, the trace lines cannot drift), the doctor renders
the one-glance verdict ("10 rungs met (the 6.6.0 floor guarantees
every rung)", or "N/10 rungs met" naming a miss) naming any
missed rung with its degradation class (verified live on a 5.10
host: 9/10, the atomic rung unmet), and the doctor's JSON carries
the same numbers additively (`{"rungs":10,"met":10,"missed":[]}`,
unprobeable never reads as met). The graceful-degradation gate is a
test, not a hope: a future rung whose introduction release sits
ABOVE the floor cannot land without naming its per-feature
degradation plan in the same commit, and the coverage pin demands
the table stay in sync with the helper set the objects actually
call. Stage 2 — the attach-time wiring that executes a plan — opens
when the first above-floor rung is adopted; writing it earlier
would be untestable speculation, the gimmick trap the ledger
refuses.

**The golden vectors — the release attestation appendix**
(night-frontier-Z5, `src/ebpf/connections/parse.rs` +
`docs/GOLDEN_VECTORS.md`). A release's checksums and GPG signature
attest the artifact — that the package is authentic and intact; the
golden vectors attest the behavior — that the engine's pure IP
layer produces exactly the verdicts the release says it does.
Eighteen frozen `/proc/net` rows (the six table families, the
byte-swap law's dedicated witness `78563412` reading back
`18.52.86.120`, the IPv4-mapped display form surviving verbatim)
plus seven rejection shapes and the eleven-code state table, each
vector carrying a stable `GV-NN:slug` id, walked by one test on
every CI run — commit and release tag alike — so a tagged release
whose parse layer disagrees with its appendix cannot exist. The
layer is a total function of its input bytes (no clock, no
environment, no map iteration), which is exactly what makes the
engine's behavior attestable knowledge: the determinism contract's
own release-time proof, reproducible on any machine offline
(`cargo test --locked golden_vectors` — no root, no eBPF, no
network). The law that keeps the appendix honest: an output change
IS a corpus change, and a corpus change is a release-note event —
the diff between two releases' appendix states is the pure layer's
behavioral changelog between them. Honest scope is stated in the
appendix itself: the vectors attest the parse law, the cross-distro
matrix attests the kernel law, the signature attests the artifact
law — three legs, one attestation. Stage 2 (per-release appendix
stamps the day release engineering cuts one) opens with the next
tag; the mechanical ratification already runs ahead of it.

## The proof layer — the for-all tier (night-frontier-Z6)

The scales above are pinned by rootless unit tests (sampled inputs,
hand-picked edges) and the SMP hammers (sampled schedules). The
proof layer (night-frontier-Z6, D1) adds the instruments above both:
a dedicated detached package, `proofs/` — the ebpf crate's own
detachment shape, so the instruments never enter the root manifest's
dependency graph — whose harnesses compile the SAME law files the
kernel object builds (the fuzz harnesses' #[path] include law: a law
the proofs verify is a law the datapath runs). Two instruments, one
per-push lane (.github/workflows/proofs.yml on every push, capped at
15 minutes wall — the estate ceiling the night-fly-1 law enforces on
every CI job), three honest tiers:

- **The for-all tier (kani, bounded model checking).** Each harness
  turns a named law into a machine-checked theorem over ALL inputs
  in its stated domain — the claims the docs make in prose ("the
  fill-detect branch is the overflow guard", "the ladder IS the
  verifier's own proof", "the cache decision table") become solver
  verdicts. Six theorems decided at census time on the pinned kani
  release (0.68.0): the consume sufficiency pair (try_consume
  deducts exactly-want iff the stock covers it, for every state),
  the 32-bucket ladder bounds and their exact power-of-two
  boundaries (hist.rs, for every u64), the hint learn state machine
  (confirm/restart/zero laws, every sighting pair), the memo word
  round-trip and the cache decision table (mmspa.rs, every
  generation/root/memo shape), the share-state word's rollover and
  ratchet laws (drr.rs, every packed word and epoch), and the
  window domain totality (during.rs, every wall instant in
  [0, NS_PER_DAY) plus the unknown-kind enforcement posture). Four
  theorems sit behind nonlinear multiply/divide circuits (the
  refill overflow guard, the hostile-state enforce totality, the
  ring stamp law, the bounded key) and stood RETIRED from CI by the
  night-fly-1 law: the sandbox census measured them unfinished at
  ten minutes and undecided under every SMT backend, the hosted
  per-push run was cancelled at 59m44s still inside its first
  harness, and their night vehicle's single scheduled fire
  (proofs-night.yml, run 44896512098) burned its full 300-minute
  cap and died cancelled with zero solver verdicts — the 15-minute
  ceiling is now estate law, and a budget the ceiling can never
  afford is not a verdict vehicle. The return condition the record
  named — a proof-shape change that fits the ceiling — is exactly
  what night-frontier-Z12 delivered: all five wired-out statements
  (the four above plus the margin-erosion monotonicity) are standing
  solver verdicts again, stronger than their pre-retirement forms,
  and the tier carries twelve theorems as one-harness matrix jobs
  (the Z12 section below holds the record; night-cybermaster-3 moved
  the grown roster onto eight shard jobs, one compile each). The rate-domain note the
  heavy theorems carried — the system's own ceiling (MAX_RATE, the
  parse family's refusal line) as the quantifier's bound — is
  RETIRED WITH THEM: the Z12 refill and enforce theorems quantify
  over the FULL u64 rate domain, hostile persistent-map state
  included, no assumption beyond the burst contract the kernel side
  sanitizes for itself.
- **The sampled tier (proptest, 4096 shrinkable cases per law).**
  Every law the for-all tier covers plus the ones the solvers
  cannot yet decide: the aggregate replace words, the tail's
  worst-8 contract, the margin-erosion monotonicity end-to-end
  through daily_active (the Z12 comparator lemma carries the
  for-all half; the day-reduction composition rides the sampler;
  the credited whole's magnitude law rode it too until the Z15
  re-census measured the direct obligation deciding — see the Z15
  section), the flow key's determinism half,
  the DRR take laws, the rate-ring stamp law. The instrument's first
  real catch is itself the record: the fraction sanitize-on-read
  law's counterexample (shrunk to rate=0, frac=NS_PER_SEC) sharpened
  the property from "stored fraction is healthy" to the exact
  documented contract — the regression store replays it on every
  run (proofs/proptest-regressions/).
- **The census verdicts (the honest NOs).** Loom was examined and
  rejected signed: no location-backed atomics (no AtomicU64::from_ptr
  in 0.7.3), and the datapath's CAS discipline is pointer-cast over
  raw map-value memory — restructuring the core-only law files for a
  test instrument, or reimplementing the protocol in a harness, would
  be a model rather than a proof of the bytes the kernel runs.
  Reopens the day loom ships from_ptr semantics — and the NO is
  standing-enforced, not archival: the proofs lane's loom-census job
  (the checks-list seat the check-name discipline signs — "Loom
  concurrency census (absence guard, signed verdict)", the Miri
  shape) re-reads the tree on every push and fails the day the basis
  moves: a location-backed atomic landing outside the kernel crate's
  access primitives (the pointer-cast discipline), or a loom
  reference or dependency landing without a standing lane. The reopen
  trigger is mechanical now. The per-instrument dependency record
  rides docs/DEPENDENCY_AUDIT.md; the tier table rides the proofs
  manifest comments.

The lane: `cargo test` in proofs/ (the sampled tier, rootless,
stable-only) and `cargo kani --lib` per harness (the for-all tier's
decidable half, the pinned kani release) — the proofs.yml workflow
runs both on every push, one invocation per harness so a verdict is
never lost to a sibling's budget, capped at 15 minutes wall; the four
solver-bound theorems stood retired from CI at the lane's darkest
hour (their night vehicle
burned 300.6 minutes cancelled with zero verdicts on its single
scheduled fire) — the night-frontier-Z12 lemma decomposition has
since re-armed every one of them as a standing one-harness job, and
the Z17 interleaving family grew the tier to twenty-six (see the
sections below). A red is a
counterexample or an undecided theorem, never a skip — and the third
seat on the proofs checks list, the loom-census absence guard, runs
no harness at all: it re-reads the census basis out of the tree and
fails loudly the day the signed verdict goes stale (a guard, not a
lane — the honest NO is enforced, not merely archived).

## night-frontier-Z7 — the byte-layout theorem (D3) and the ACK-clock census (D4)

The Z7 depth lands two records, one theorem and one rejection, both
rootless, both honest about what they verify.

**D3 — the byte-layout theorem (the schema contract, machine-checked
over its whole history).** The stats row (cgroup_limiter_stats — the
kernel twin math.rs's LimiterStats, the userspace mirror
LimiterStatsRaw) carried its layout history as prose (the schema
ledger, v1..v30 in schema_ledger.rs, v31 onward beside the anchor)
and as spot pins (the include_str! version-equality pin, the size
pins, the offset-48 retirement note). The deepening turns the whole
table into one generated rootless test —
test/ebpf/limiter/schema_layout_tests.rs, wired as schema.rs's second
test module — whose five-era version table (v1..v35, every era
carrying its ledger anchor) is walked for every version and every
word under three laws: offsets strictly increasing with append-only
bumps (words never move, never disappear, new words land 8-byte
aligned beyond the old tail), retired words hold their pinned offsets
forever and never un-retire (the v29 offset-48 zero contract), and
row size derives from each version's own words, never shrinks, and
rides version boundaries only. The live bindings bind the table to
the real bytes — every LimiterStatsRaw field maps by name and offset
onto the current era, the row size rides size_of, and the 2030 gate
pins the table's top version to SCHEMA_VERSION_EXPECTED: the next
schema bump cannot land without extending the table, and the laws
then verify the new era obeys the same discipline. Verified both
ways: the walk passes clean, and a deliberately corrupted pin fails
loudly naming the field, the offsets, and the law. A maintainer in
2030 cannot silently break a retired word's offset — the theorem
gate fails the push.

**D4 — the ACK-clock hypothesis (the ninth lane, research note only).**
The one lever class the eight physics losses leave unowned — shaping
the sender's ACK clock at cgroup scope, synthetic RTT inflation via
delayed-ACK modulation, targeting losses 3 and 4 — now carries its
whitepaper and its signed census verdict
(docs/ACK_CLOCK_HYPOTHESIS.md): ten rungs, every fact verified
against the v5.15 sources line-cited, the inflation direction censused
NO on the floor. The census's honest delta beyond the vault's
predicted flat NO: TCP_BPF_DELACK_MAX shipped IN 5.15 — a real,
cgroup-scoped, sock_ops-reachable ACK-timing write — but the rung is
INVERTED (the setter rejects any ceiling above the kernel's own
200 ms TCP_DELACK_MAX; the consumer clamps the ACK timer down), so
the only reachable direction makes ACKs leave sooner — more upstream
packets, a faster sender clock, fatal to the hypothesis in three
independent ways the record carries. The reopen conditions are named
and sharp (a raisable ceiling, a per-ACK callback, suppression plus
emission at cgroup scope, forced-delay semantics); the reopen path
runs experiment-before-code on the project's own harness; the shelf
holds at -11000m — whitepaper vault only, zero code.

## night-frontier-Z8 — the claims-instrument closure (D5) and the bypass shelf (D6)

The Z8 depth lands one closure and one shelf: the last standing open
find signed into the machine record, and the one deepening that
stays on the shelf on purpose.

**D5 — the claims-instrument closure (the one standing open find,
closed at the real instrument's own count).** The sharpest-skill
audit (night-dragon-lts-1, section 5) re-checked the memory-safety
claim's basis mechanically and found it not standing: no wiring
anywhere enabled `clippy::undocumented_unsafe_blocks` (a
restriction-group lint the default groups never turn on — CI's
`-D warnings` does not reach it), and a static census mirroring the
lint's positional rule counted 120 unsafe block openers in the tree
(`src` 61 + `ebpf/src` 59) with 78 carrying no safety-mentioning
comment in the window — the rationale genuinely living at doc level,
the house convention the mechanical lint does not read. Two
owner-call options were recorded: wire the lint as a standing lane
and annotate, or re-spell the LTS-14 row's basis to the convention
the tree actually holds. The owner took the first, across four
signed rounds, each measured before it moved: the lts-2b closure
annotated the gap at the real lint's own count — 109 sites (68
root-crate: 61 blocks + 7 unsafe impls the static census cannot
see; 41 kernel-crate blocks), every site carrying its actual local
invariant, comments only, the lint measured zero on both crates
(98d1a1e); lts-2c took the owner's call and wired the standing deny
gate through one `[lints]` table per manifest — the root manifest
and the detached kernel crate each carrying their own, level deny
so every clippy invocation anywhere enforces the basis instead of
CI alone, clippy-namespace only so plain rustc lanes byte-behave
unchanged, the negative probe (a temporary undocumented unsafe
block) denied with exit 101 naming the lint (d6c98d6); lts-2d took
the kernel crate's pre-existing warn noise to zero (39 sites across
nine files), the deny gate live during every edit; lts-2e made the
kernel instrument standing — ci.yml's ebpf-host job runs
`cargo clippy --locked -- -D warnings` on the pinned nightly beside
the direct crate build, every push and PR. The delta between the
census's 78-of-120 estimate and the lint's own 109 is the
record's precision lesson: the static rule approximates the lint's
accepted-comment semantics (inside-block first-statement comments,
distance edges, the unsafe-impl class it never counts), so the
closure was driven by the real instrument, not the estimate. The
basis re-measured zero on 2026-11-17 at 046212d (check-all 53.6s
exit 0, gate-keepers 27/27). LTS-14's memory-safety row is no
longer a claim; it is a gate.

**D6 — the bypass three-way reconciliation (the low rung, shelved
by verdict).** Exists today: the bypass.rs interface-delta shadow
audit (scale 10), the apply-side cgroupfs liveness census
(night-total-hardening-1 find 1), the observer census maps. The
deepening would cross the three inside the EXISTING status/depth
JSON — a cgroup alive in cgroupfs, booking zero observer rows,
while its interface delta is nonzero, names a bypass class the
interface-only delta cannot (namespace-hosted workloads exiting
another interface). Shadow only; detection never enforcement. The
honest caveat holds: the audits call the bypass lane PEAK, and a
new lie-class surface must earn its place — a marginal deepening is
not field evidence, and building it without a witnessed miss is
exactly the innovation-for-its-own-sake shape the honesty rule
forbids. Verdict: SKIP unless field evidence arrives. The trigger
is recorded in the deferred ledger below (a user-reported bypass
class the delta demonstrably misses); nothing was built.

## night-frontier-Z9 — the verifier budget ledger (D7)

The gap the ledger's own prose recorded without a number: "the
enforcer's budget is FULL, pre-existing" — and the only verifier-cost
figure in the tree was a failure story (the mirror's census refusal,
"Processed 1000001 insn"). Nothing pinned what the verifier charges
for the six programs the estate ships, so a verdict-path change could
eat the floor kernel's headroom silently: the one LTS failure class
that arrives without any code misbehaving on the machine that measures
it. The Z9 depth turns the verifier's own cost into a pinned contract
— **the verifier budget ledger** — the first verifier-cost gate this
class of tool carries.

**The instrument** (`scripts/supermassive/verifier-budget-test.py` +
`verifier-budget-ledger.json`, riding the supermassive lane as its own
shard pair on BOTH kernel envelopes). The battery loads both embedded
objects on the kernel it booted (a real strict apply for the limiter's
four programs, a live eagle-eyes monitor session on a pty — the
survival battery's proven shape — for the observer's two, whose lazy
camera pins nothing and whose programs exist only mid-session), and
prices every estate program with the kernel's own channels. The price
is `verified_insns` (UAPI aba64c7da983, the v5.16 merge window —
"bpf: Add verified_insns to bpf_prog_info and fdinfo"), read through
BPF_OBJ_GET_INFO_BY_FD at its fixed UAPI offset (216 — appended after
recursion_misses, before the attach_btf words, identical on every
kernel that carries the field), behind three gates the info struct
itself carries: the filled length names a pre-5.16 kernel's shorter
struct, the type word must be an estate program type, and the id word
must equal the bpftool-confirmed program id.

**The identity channel that cannot lie**: the limiter's four programs
come through their pinned files (`prog show pinned <file>` — the pin
name IS the loader's program name), and the observer's pair through
the kernel's own link table (`link show` — the surface NIGHT-boost-12's
hunt proved carries zyntralium's links, since `cgroup show` walks only the
legacy attach list) joined on attach direction. The kernel-side program
NAME is not an identity the census leans on: aya stamps prog_name only
when its BpfName feature probe passes, and the live reads saw empty
names beside the tools' own tables.

**The laws** (each enforced live, validated rootlessly by --self-test
and twelve negative probes):

- **The completeness law** — every program the estate loads carries a
  row in both envelopes; the inventory gate arms at landing, never
  deferred.
- **The growth law** — a measured value above the pinned budget fails
  the battery; a raise names its number and reason in the row's
  history.
- **The ratchet law** — lowering is free and recorded.
- **The census law** — a null budget is census debt: the landing run
  measured in census posture (`armed:false`, MASS-CENSUS rows printing)
  and the arming commit pinned the watched run's numbers and flipped
  `armed:true` in the same change; no half-armed state exists.
- **The availability law** — the verified_insns field landed in the
  v5.16 merge window: the 5.15-era floor kernel did not expose it
  (the kernel fills 80 of the info bytes and the census names the
  absence), so that era's floor envelope priced by inventory — the
  load-proof IS the floor's gate. The 6.6 LTS floor
  (night-before-newyear-1) exposes the field: the floor envelope's
  inventory pricing is now the census law's bootstrapping state,
  and the first watched 6.6 census's MASS-CENSUS rows are the
  numbers its arming commit pins.

**The live lessons the first runs recorded** (each one a seat the
next maintainer walks around): the FIELD is kernel UAPI, the DISPLAY
tool only grew it in Oct 2026 — the staged bpftool never printed the
number, so the census reads the kernel directly; the cgroup id is the
kernfs inode (NIGHT-hunt-31 — no cgroup.id file exists in any mainline
kernel, and the first census run stepped into that documented trap);
`bpftool prog show`'s pin filter spells `pinned`, the positional path
reads as an unrecognized token; `cgroup show` walks only the legacy
attach list; link-table rows span two lines (the attach_type word on
the tab-indented continuation); and the calibration counts the prog
types from the header's own order (TRACEPOINT at 5 — a dropped entry
made the first gate refuse a CORRECT program info with type-7).

**The armed numbers** (the supermassive census run 44595619920,
kernel 7.3.0-11-generic, the calibrated (13,15) channel, fill 232):
enforce_dl 664129, enforce_ul 703842, zyntralium_recwn 139, zyntralium_pace
63, observe_egress 70, observe_ingress 70 — carried verbatim into the
ledger's head rows as budgets, with the floor rows null forever (an
inventory envelope cannot price). The mirror's reopen condition "a
walk-cost optimization frees the enforcer's ceiling" is now measurable
by the same gate: the ledger IS the ceiling's ruler.

**The observability rider**: the guest console is a read-hostile
channel, so the census emits its rows as ::warning:: workflow commands
(warnings create check-run annotations; notices do not) sized to the
ten-per-step cap, the watch summary step re-emits the failure bullets
under its own budget, and every shard uploads its boot log as an
artifact. The diagnosis and the numbers land where the API reads them.

## night-frontier-Z10 — the no-corruption theorem (D8)

PHILOSOPHY.md names the fear: "terminal corruption is the one bug
class a monitoring tool cannot apologize its way out of." Every
countermeasure the tree carried before this depth was an EXAMPLE of
the emission contract holding — the layered reset contract, the
five-layer `--reset-terminal`, the raw-frame capture diffed
byte-identical, the ghost-cell soak's 20,000 replayed frames —
evidence by enumeration, never a for-all. And the proof layer (Z6)
rode only the ebpf law files: the renderer's own engine had no
theorem. The Z10 depth closes exactly that gap.

**The instrument** (`proofs/src/vt_model.rs` + `terminal_laws.rs` +
`kani_terminal.rs`, wired in `proofs/src/lib.rs` beside the Z6
cores): the diff emission engine (`src/terminal/diff.rs`) is
included into the proof crate by `#[path]` — the fuzz harnesses'
include law, the SAME bytes the flagship binary runs — and a
minimal VT state machine is checked against it. The model
implements exactly the emission set the engine owns (HOME,
MoveTo at column 1, erase-below, erase-EOL, LF, content payloads,
with complete SGR spans riding content verbatim — the render
layer's style bytes are content, and a style change is a row
change) and is deliberately STRICT: any token outside the grammar
panics, the `ESC[2J` class included. One law quantifies over frame
pairs — for EVERY pair (prev, next) in the domain,
`apply_terminal(emit_diff(prev, next), prev) == next` — and three
structural laws ride the same check: the absence of `ESC[2J` in
any emission, the idle fast path's zero-byte verdict for an
identical frame at identical geometry, and the
one-batched-write-per-frame rule with the emitted byte count equal
to the bytes the write carries.

**The two tiers, the Z6 shape**: proptest's sampled tier runs the
session property over wide frames — up to 64 rows x 200 columns,
three-frame sessions with independently generated geometry
(first frames, width resizes, tall regimes, grows, shrinks, and
idle repeats all occur naturally; 4096 shrinkable cases per run) —
riding the proofs.yml property lane's existing `cargo test` seat,
per-push. Kani's for-all tier STATES the same conformance law over
the bounded 3x8 domain (two-symbol alphabet in full-width rows,
fully symbolic row counts and screen heights) as the harness
`emission_conformance_holds_for_all_small_frames` — and the census
around it is now a two-machine record: the first census (four local
attempts: 4x16 at unwind 120, 3x8 at 72 before and after the
parser's token-budget restructure, 2x6 at 44) measured the solver
out of memory inside about two and a half minutes on the 4 GB / 2
CPU sandbox; the 2026-11-21 census extended it to eleven shapes and
both machines — 2x8@68, 3x4@68, 1x8@68, 2x4@36, 2x6@44, 1x4@36,
1x4@24, and the MINIMAL 1x1@16 all die in the sandbox kernel's
global OOM (cbmc, anon-rss 3.35 GB, the sandbox's ceiling), and the
hosted 16 GB runner killed the 3x8@68 seat mid-symbolic-execution
twice (runs 44727607551 and 44876980805, both at 24-25 minutes, no
solver verdict, the sibling seats alive past minute 27). The
measured law the census proves: the weight is INVARIANT to the
domain dimensions — the engine's own symbolic heap (the frame
vectors the emission swaps and clones, the emission buffer's
growth, the model's rows, and the panic-path machinery the direct
indexings carry), not one shrinkable circuit, is the wall. The
harness removed its own measured-heaviest single path (the
symbolic-length `truncate`'s slice-index panic branch; rows are
full-width now, variable lengths ride the sampled tier) and it
still exceeds every ceiling. The seat therefore STANDS DOWN from
the night matrix by measurement — a red that can never become a
verdict is not an honest finding shape — and returns when one of
its named levers lands: per-loop unwind annotations on a toolchain
generation that carries them, a behavior-preserving proof-friendly
indexing form inside the engine, or the lemma decomposition that
splits the stream conformance into per-token theorems (each its own
signed round). The per-push kani seat keeps the Z6 theorems it can
afford; the sampled tier covers the wide frames meanwhile.

**The model sharpened itself first** (the Z6 fraction law's
precedent, honest again): the sampled property's first
counterexample was not an engine bug — it was the MODEL being
stricter than the grammar it checks. The strict parser rejected
the engine's bare `ESC[H` (HOME) for failing the MoveTo shape it
shares a final byte with; the grammar gained the HOME arm and the
witness rides the committed regression store
(`proofs/proptest-regressions/terminal_laws.txt`) like Z6's does.
The theorem is therefore also a model-conformance pin: a future
emission token the model does not know fails the lane the same
way, and the model must be taught the token deliberately — never
silently.

**Why never-done**: tmux, vim, cosmostrix — no terminal renderer
ships a machine-checked emission law against a modeled terminal
state. The claim is whitepaper-grade and mechanical: the first
terminal renderer whose diff emission is machine-checked against a
modeled terminal state — the proof is a solver verdict and a
shrinkable-witness property lane, not prose.

**The honest appendix boundary** (the golden vectors' rule): the
theorem holds over the op-set the engine emits and the domains the
instruments state. The model is a MODEL: its resize semantics
(shrink drops the bottom rows, grow reveals blank ones) and its
row-as-payload equivalence (content is written wholesale at
column 1; the erased tail is blank) are the standard terminal
reading the standing soak already verified across 20,000 frames,
restated as law. Rows in the theorem's domain carry plain payloads
plus complete SGR spans — a payload impersonating a cursor move or
an erase is outside the render layer's contract, and the model
rejects it rather than guessing. The engine's probe wrappers
(`src/terminal/raw.rs`) are not includeable standalone (their
crate paths reach the whole terminal module), so the proof crate
restates the piped-sink answers beside their source
(`proofs/src/raw_stub.rs`, the Z6 `SYSTEM_MAX_RATE` restatement
precedent) and the harnesses drive the size-injectable cores the
benchmark harness already pins — the probes never enter a verdict.
The for-all tier's domain is the bounded pair (blank to first
frame, first frame to next frame) at 3x8 with a two-symbol
alphabet in full-width rows; variable row lengths, multi-hop
sessions, SGR-bearing rows, and the wide-frame domain ride the
sampled tier, where the solver's budget is not a guest. The tier's
solver verdict is the measured-open gap the census records (see
"the two tiers" above); its stand-down is the honest shape until a
lever lands.

## night-frontier-Z11 — the zero-heap frame ladder (D9)

Z4's allocation lens named the frame's remaining heap events and
staged them; Z11 closes the ladder's stages and pins every landing.
The floor pin (`steady_state_frame_composition_allocates_zero`,
test/ebpf/render/bench_floor.rs since the Z13-8 split) measures the
QUIETEST busy frame through a counting global allocator — the walk
STEPS until a contamination-free window reads the composition's own
count, bounded at 4096 busy frames (the lens's counter is process-
wide, the battery's parallel tests leak into windows, and Z13-12's
musl twin once contaminated every window of a 32-frame sample; a
real regression raises every window including the clean ones, so the
assert keeps its power). Its ceiling lowers in the same commit that
closes a named site — the ladder's own ratchet. The
measured floor, one line per stage, all on the same glibc dev box
and the same fixture:

- 249 heap events per frame — the pre-pool era (Z4's baseline).
- 164 after Z4's pooled-line discipline (~172 on the musl CI twin —
  the heap events are code x allocator, so every ceiling carries
  cross-allocator headroom).
- 150 after Z11 stage 1: the title bar, the swept bar, the grid
  lines, and the rail escapes write into caller-owned buffers
  (`title_bar_into`, `push_swept_bar`, `grid_line_into`,
  `push_rail_escape`, `push_sweep_run`), the frame path pops pooled
  rows for them, and the sweep memo's hit path appends the composed
  bytes instead of cloning them — the clone WAS the per-frame heap
  event the memo itself was paying.
- 100 after stage 2: the border wrap composes IN the pooled rows
  (`fit_in_place_border` walks the buffer in place, the background
  re-open splice lands via replace_range, the rails write through
  the escape twin, and the composed row stays in the buffer the
  call site handed over — the old shape even discarded that pooled
  buffer with `*line = row`); the closing row rides a pooled buffer
  with the sweep runs appending from the memo; the per-frame
  background escape writes into a retained module scratch. A
  drift-guard pin holds the in-place fit and the reference fit
  byte-identical over a hostile row set (CJK, wide glyphs, escapes
  mid-row, unclosed colors) — and it earned its keep immediately:
  its first run caught two wrong box-drawing escapes in the port
  itself, fixed before landing.
- 86 after stage 3a: the detail tree's line composition pushes
  pooled rows (`push_detail_lines` and the holder/endpoint/
  steady-rate twins beneath it) — the per-cgroup owned Vec<String>
  of fresh format!-built Strings was the named site.
- 34 after stage 3b: the footer's rows write into pooled buffers —
  every census, speed-pair, limit, legend, status, and signature
  row (the grey and brand brackets push their static opens and
  resets around `write!`-composed figures; the counts ride the Z4
  twins). The source-scan pin that grepped the old `brand(&format!())`
  spelling now greps the tier's own markers — the same contract,
  the into-twin's spelling.

The named remainder (each a stage-4 reopen, honestly small): the
detail tree's holders' walk scratch (the outer Vec plus one Vec per
holder), the signature engraving's internals (the output layer's
identity seat), and the focus view's own tree
(`full_detail_lines` plus the ranked board's Vec — outside this
pin's window, its own lens when the focus frame earns one).

**The A/B the owner's law asks for** (frame-bench.py, quick window
vs quick window, byte-identical LCG fixture, before = b21d345,
after = a3387d2): bytes/frame 1919.0 on both sides — the visual
parity the 204 render pins already proved, read back through the
metrics (emit bytes/frame 682.1 vs 682.2, density gini 0.3263 vs
0.3265, frame entropy 3.3526 vs 3.3515, dirty cells 113.5 vs 113.8
— every delta inside the window's noise). The allocation floor
dropped 164 to 34 across the same boundary: 4.8x fewer heap events
per frame, the deterministic-latency win without a visual change.

**Why it matters**: the monitor loop renders all day — a
zero-heap-approaching frame path means no allocator jitter in the
per-frame latency, no GC-adjacent pauses (Rust has none to amortize,
but the malloc/free churn still taxes the path), and a craft ceiling
a counting allocator in CI pins end to end. The claim this stage
earns: the composition half of the render loop runs at a measured
34 heap events per frame (down 86% from the pre-pool era), with the
pin holding every landing and the named remainder staged for the
next session.

## night-frontier-Z12 — the for-all completion (D10, the lemma decomposition)

The proof layer's own record named the lever ("the tier returns the
day its verdict fits the ceiling — lemma decomposition") and the Z12
depth is its execution, measured first. The census re-ran every
wired-out harness solo on the pinned kani 0.68.0 and, for the first
time, ISOLATED the wall instead of recording a timeout: the shapes
that grind are (1) division-inversion derivations (from
`elapsed < threshold / rate` conclude `elapsed x rate < threshold` —
the refill guard's pre-Z12 obligation), (2) multiply-monotonicity
relations (`elapsed <= NS` implies `elapsed x rate <= NS x rate`),
and (3) function-boundary arithmetic equalities (the harness's
recomputed mod/div chain against the function's internal one). The
shapes that decide in fractions of a second: constant div/mod chains
with CSE, constant-multiplier range claims over bounded symbolics,
single-site range bounds, and pure comparison implications. One
batch-measurement artifact fell out immediately: the bounded flow-key
collector decides in 0.2s solo — its pre-Z12 retirement was the
batch's cost, not its own.

**The rebirths, one per wall class:**

- **refill_credits — the split-multiply guard (the overflow-guard
  theorem, stronger than pre-retirement).** The fill-detect compare
  moved to the PRODUCT side of the threshold — the predicate the
  function's own contract always stated ("the exact arithmetic runs
  only while `elapsed x rate < 2 x burst x NS_PER_SEC`"), now the
  literal code: rate splits into its 32-bit halves, the one-second
  cap bounds both multiplies under 2^62, a shift-carry compare reads
  the overflow bit (the true product is `q x 2^32 + low`, and it
  reaches 2^64 exactly when `q` reaches 2^32), and the fitting side
  assembles the exact product. The shape is BIT-EXACT against the
  division-era form for every input — hostile rate, hostile burst,
  every boundary — so the boundary-window delta class the first
  draft carried does not exist. Two hard finds rode the landing: the
  prebuilt-parity gate caught the first draft's `checked_mul`
  lowering to the `__multi3` compiler-rt helper the aya loader
  cannot relocate (the gate's own find, the fail-closed arm working),
  and the split form is the gate-clean answer. The dividend: the
  per-packet refill path drops a symbolic 64-bit division from the
  BPF object, and the theorem's rate quantifier drops the
  SYSTEM_MAX_RATE assumption — for ALL u64 rates, the hostile
  persistent-map state included. The credited whole's magnitude law
  (`whole <= rate + burst`) stays with the sampled tier by
  measurement (wall class 2), the boundary vectors
  (`refill_credits_fill_detect_lands_on_the_threshold_edges`,
  `refill_credits_division_boundary_window_pins_the_product_shape`)
  hold the edges. The verifier budget's verdict was measured, not
  guessed: the first draft predicted a walk ratchet (a division out
  of the path seemed smaller to explore) and the Z9 census measured
  the OPPOSITE — the overflow branch and the product reassembly
  widened the explored walk by +2506/+2287 states on enforce_dl/ul
  (+0.35 percent), the growth law raised both budgets in the same
  commit and named the reason, and the trade is the honest one: a
  small verified-state price for a guard that carries no symbolic
  division and no loader-unrelocatable helper.
- **enforce — the hostile-state totality (the deepest statement in
  the tier).** The full verdict path (security-3 seed clamp, the
  window-ownership CAS, the refill, the lts-8 consume retry, the
  booking) now decides in 4.5s on the 2-CPU sandbox: with the refill
  guard structural, every remaining obligation is a range claim or a
  single-threaded CAS composition. The theorem keeps its full assert
  set — the boolean verdict, the burst cap on the stock, the
  sanitize-on-read fraction law — and quantifies over the same
  unbounded rate domain.
- **the ring law — two lemmas, honestly split.** Lemma one: the
  unbounded index bound (`(now / 1s) % 8 < 8`, for all clocks). Lemma
  two: the stamp protocol over the residue-complete clock range
  [0, 8s) — every index residue and every stamp-vs-window comparison
  class occurs there, the pre-states are arbitrary u64, and the
  protocol's translation invariance under `w -> w + 8k` generalizes;
  the harness states the domain reduction instead of hiding it, and
  it UPGRADES the pre-Z12 claim while it is there: all eight slots
  carry symbolic pre-states, and the no-backward law plus the
  untouched-slot law ride beside the stamp law.
- **the margin law — the extracted comparator.** `daily_active_rel`
  (a pure move out of `daily_active`, both trees compile it) is the
  three-comparison erosion law the for-all tier proves over every
  (rel, len, margin) triple; the day-reduction composition stays
  with the sampled tier and the during_tests vectors because the
  definitional link across two recomputed mod chains is wall class 3.
- **the bounded flow-key collector — re-armed as measured.**

**The lane**: proofs.yml carries TWELVE theorems now, as the matrix
of one-harness jobs the return condition always named — one verdict
per job, a grind can never starve a sibling's, every ceiling the
estate's own. The measured verdicts (2-CPU sandbox, the conservative
bound against the hosted runners): refill 1.5s, enforce 4.5s, ring
0.02s + 1.2s, margin 0.1s, flow-key 0.2s, the six standing theorems
unchanged (0.02–0.5s each). The tier table: twelve solver verdicts
per push, rootless, no assumptions hidden. (Vehicle history: the
Z12 matrix is the record above; night-cybermaster-3, 2026-12-31,
re-cut the grown sixty-three-harness roster onto eight shard jobs
that each compile once — `scripts/ci/kani-shard.sh` — after
measuring the one-harness matrix at 672 s of solver work against
63 jobs of setup and runner-slot contention, 11.4 minutes of wall.)

**Why never-done**: no per-app bandwidth limiter in this class ships
a machine-checked totality theorem over its verdict path — and none
ships one over the FULL hostile-state domain the persistent maps can
carry. The honest residue is named, not hidden: the credited whole's
magnitude law rides the sampler (wall class 2) — UNTIL the Z15
re-census measured the direct obligation on the post-Z12 bytes
deciding and landed it in the standing refill theorem (see the Z15
section; the Z12-era probes had measured a neighboring derivation
class, not the obligation itself) — the Z10 emission
conformance seat stays stood-down (the engine-heap circuit class,
its levers unchanged, re-confirmed by the Z15 per-path census), and
the Z12 census's probe record — which
algebra this solver generation decides — is the next maintainer's
map for every future harness.

## night-frontier-Z13 — the subprogram census (D11) and the zero-heap completion (D12)

### D11 — the bpf2bpf subprogram census: the rung the mirror named is already landed

The hole: the mirror's deferred entry (and the Z6 audit beside it) carried
two unmeasured sentences — "the B2B subprogram shape cannot dedup on a
loader that ships no func_info", and a reopen condition "the hand-rolled
loader ships program func_info (BTF-driven B2B dedup — real verifier
headroom for any future enforcer lane)". Both date from the raw-syscall
loader era; nothing in the tree counted the subprogram population of the
two embedded objects, and nothing recorded whether program func_info rides
the load path. A verifier rung proposed on unmeasured premises is exactly
the shape the estate's honesty law refuses — so Z13 measures before it
builds (the ACK-clock census precedent, Z7's D4).

The instrument (`scripts/supermassive/verifier-subprogram-census.py`): a
raw ELF/BTF walk of both embedded objects — BTF_FUNC kinds with linkage,
.BTF.ext func_info records, every call instruction (opcode 0x85) split by
its src_reg spelling, and the R_BPF_64_32 call relocations (the bpf-linker
on-disk spelling of a not-yet-relocated b2b call: opcode 0x85, imm -1, the
target arriving through the reloc; the loader rewrites it to
BPF_PSEUDO_CALL with the callee's byte offset at BPF_PROG_LOAD time). No
kernel needed; the objects are the parity-gated bytes both lanes embed
(ebpf-prebuilt/manifest.toml + scripts/gates/check-prebuilt-parity.sh).

The measured population (the v80.4.0 objects, the night-frontier-Z12
build):

- `zyntralium-limiter.o`: 10 BTF_FUNC kinds — the four estate programs
  (enforce_dl cgroup_skb/ingress, enforce_ul cgroup_skb/egress,
  zyntralium_pace and zyntralium_recwn sockops) plus ONE user subprogram:
  `hist_record` (static linkage, .text+0, 292 insns), and the five
  compiler builtins (memcpy, memmove, memset, bcmp, memcmp). 30 b2b call
  sites, all in the two enforcers: 1 x hist_record + 14 x memset per
  enforcer, every one reloc-backed.
- `zyntralium-observer.o`: 7 BTF_FUNC kinds — observe_egress and
  observe_ingress plus the same five builtins; ZERO b2b call sites and
  zero relocs (the dead rung by measurement on the observer side).

And the load-path proof (the sentence the audits got wrong): the loader is
not the raw-syscall walker of the Z6 era — it is aya 0.16
(`EbpfLoader::load`, src/ebpf/limiter/mod.rs), and aya-obj 0.6 parses the
objects' .BTF.ext func_info (the obj.rs Program struct carries
func_info/func_info_rec_size, filtered to the program's own section), then
aya fills them into the BPF_PROG_LOAD attributes (aya programs/mod.rs:
`func_info: func_info.clone()` into the load attr). Program func_info
ships on EVERY load — measured 116 B covering all ten limiter functions,
84 B all seven observer functions.

The verdict, three parts:

1. The rung "ship program func_info (BTF-driven B2B dedup)" is NOT A RUNG
   ANYMORE: it is the load path's standing reality. The mirror's reopen
   condition is satisfied-today and retires as a condition (the mirror
   landed at night-frontier-Z22 once the remaining walk-cost condition
   measured open — the Z14 callee rung — and the owner called it; the
   callee-once shape this census mapped is the landing's own spine).
2. The Z9 verifier budget ledger's armed numbers (enforce_dl 666635 /
   enforce_ul 706129, the night-frontier-Z12 raise, supermassive run
   45001505055) are measured ON THIS load path — they already carry
   whatever B2B dedup the kernel applies to the shipped func_info and the
   30 call sites. No hidden headroom is unlocked by "shipping func_info";
   it ships.
3. The census is the map for the future rung that DOES exist: the estate's
   b2b machinery (one static subprogram, one shared callee class, both
   enforcers calling it) is present and Z9-measurable — a future enforcer
   lane that wants the callee-once walk shape (the mirror's walk-cost
   condition) can lean on this shape and price it through the budget
   ledger. The observer's census is the honest zero: nothing to dedup
   there. (The rung landed as night-frontier-Z14 — the callee family,
   the walk collapse, and the two boundary laws the load census paid
   for; see the Z14 section above.)

The mirror's ledger correction rides this census (the stale loader
sentence and the satisfied reopen condition are rewritten in the deferred
entry, with this section as their proof).

### D12 — the zero-heap completion: the lens ceiling reaches zero, and the focus view too

The Z11 ladder stopped at 34 heap events per frame with the remainder
named — the detail tree's walk scratch, the signature engraving's
internals, the focus view's own tree. Z13 closes every named site,
measured phase by phase with the lens, each site named before it died:

- **stage 4a** (night-frontier-Z13-2, 19da5d2): the detail tree's
  holders' walk reads its endpoints through the capacity-warm
  HOLDER_WALK index buffer — the outer Vec plus one Vec per holder
  plus the ranked `to_vec` copy per multi-socket holder are gone.
- **stage 4b** (night-frontier-Z13-3, 4fbd782): the signature
  engraving materializes once into a `OnceLock<String>` and returns
  `&'static str` — process-constant bytes never re-format per frame.
  The ladder's ratchet: 34 -> 30 -> 27.
- **stage 4c** (night-frontier-Z13-4, d289db8): the composition's
  remaining events close whole — the board composes in the session's
  own warm scratch, the engraved footer assembles into the retained
  FOOTER_BLOCK with the champion's name resolving into the warm
  TOP_NAME buffer, the per-row detail block rides the retained
  DETAIL_BLOCK scratch, the scroll note composes into the pooled
  scratch, and every blank pad row pops the pool (a fresh
  `String::new()` carried zero capacity and the border wrap grew it
  six heap events per row). Every dropped row — the champion trim,
  the over-budget break, the scroll-note pop — hands its buffer BACK
  to the pool: dropping a pooled row starved the warm capacity and
  made the next frame pay a fresh allocation the walk could see. The
  measured quiet count: 27 -> 0, `FLOOR = 0` as an `assert_eq`.
- **stage 5** (night-frontier-Z13-5, 52f797b): the lens extends to
  the single-cgroup focus view — the uncapped full-detail tree composes
  as pooled rows through the SAME HOLDER_WALK scratch (5a, 114 -> 85),
  the key/value chrome rides the into-twin family with the blanks
  popping the pool (5b, 85 -> 7), the id lane resolves into the
  frame's STACK buffer and the baseline phrases compose through the
  pooled twins (5c, 7 -> 2), and the last two events were the walk's
  receipt, not a site: the focus title scratch was dropped without
  returning to the pool, the balance was EXACT, and the closing row's
  pop starved every frame — one recycle, zero.

The claim this closes: **a full-duty terminal monitor whose
steady-state frame allocates zero bytes — the ranked board and the
single-cgroup focus view alike — machine-pinned in CI with a counting
allocator ratchet**. The pins walk busy frames until a
contamination-free window reads the zero — `quietest of N walked
frames = 0 (floor 0)` on both frames, the scheduler lottery of the
parallel battery's global counter out of the verdict (Z13-12); the
htop/tmux/vim class allocates per
frame. The honest residue stays named: the claim covers the
composition half and the focus walk (the diff engine's half was
already zero, NIGHT-blade-16), the fixtures' assembly sits OUTSIDE
every lens window, and the owned twins that remain do so behind
`cfg(test)` for the oracle pins. The pins' homes after the Z13-8
split: `test/ebpf/render/bench_floor.rs` (the ranked frame) and
test/ebpf/render/bench_focus.rs (the focus view) — one file per
contract, the A/B harness staying in bench.rs.

## night-frontier-Z14 — the callee rung (D13): the enforcer's walk collapse

The rung Z13's census named: the b2b machinery (one static
subprogram, program func_info on every load) was present and
Z9-measurable, the mirror's walk-cost reopen condition pointed at
exactly this lever, and the Z12 lesson fixed the discipline — a
walk change is guessed by nobody, the ledger decides. The move:
the verdict path's DUPLICATED tail family — the code every
enforcement lane carries a flattened copy of at each call site —
becomes bpf2bpf callees, the shape hist_record has shipped since
night-frontier-2B. An inlined copy is priced by the verifier's
walk at every site it is flattened into, and the walk's state
pruning can never merge two copies at different instruction
addresses; a callee is one instruction range whose own frame keeps
its stack writes out of the caller's compared state. The landed
family: `ring_verdict` (every lane's return wrap — five sites),
`ecn_rescue` (the group and DRR drop tails), and `quic_flow_key`
(the 717-insn QUIC parser the per-socket and flow lanes each
carried whole — two sites), all `#[inline(never)]` beside
hist_record in the shipped objects.

**The boundary law, measured twice before it was believed** (the
Z14 load census, a local micro-VM instrument booting Debian's
7.3.5 kernel — the same 7.3 generation the ledger's armed pins
were priced on, reproducing the armed numbers byte-exactly on the
baseline side before the change was judged): a bpf2bpf argument or
return must be a SINGLE MACHINE WORD. The six-function family
first tried was refused by the kernel's verifier twice, at two
distinct boundaries — a 16-byte `Option<*mut>` argument crosses as
a stack arg the subprogram ABI refuses to read ("invalid read from
stack arg off 8", the ecn_rescue site), and the same shape carrying
`Option<*mut>` RETURNS was refused at the get_stats_ptr site
beside it (a register-invalidation verdict at the caller's
post-call code). ecn_rescue's stats seat therefore rides a RAW
pointer with null as the caller's None — the Option's own niche
spelling, semantically identical, one word wide — and the
get-or-create trio (`get_stats_ptr`, `get_bucket_ptr`,
`get_debt_ptr`) stays inline per the seat law: their bodies are
22-29 insns each (second-order walk beside the three big bodies),
their `Option<*mut>` returns would cross the measured boundary
law, and the call-site adaptation would churn enforce.rs against
its 600-line cap. Single-site helpers stay inline for the same
seat-law reason — a callee for a body reached once adds the call
sequence without removing any duplicated walk. The full record
lives in enforce_helpers.rs's Z14 block; the ABI law is the kind
of kernel truth this tree records because it cost two load
censuses to learn.

**The A/B, same kernel both sides** (the local instrument's
discipline: baseline objects first, armed-ledger reproduction
confirmed, then the factored objects):

| program | before (the armed pins) | after | the collapse |
|---|---:|---:|---:|
| enforce_dl | 666635 | 141893 | -79% |
| enforce_ul | 706129 | 133020 | -81% |
| zyntralium_recwn | 139 | 139 | at pin |
| zyntralium_pace | 63 | 63 | at pin |
| observe_egress | 70 | 70 | at pin |
| observe_ingress | 70 | 70 | at pin |

The enforcer's walk collapsed to a fifth of its armed budget —
524742 / 573109 verified_insns of headroom freed — while the four
programs outside the verdict path sit exactly at their pins
(untouched, as designed: the observer's census stays the honest
zero). The object tells the same story from the other side: each
enforcer section shrank from ~4.67K to ~3.1K insns (the duplicated
bodies now emitted once in .text), and the callee frames move each
callee's init scratch off the enforcer's single 512-byte stack
frame — headroom future enforcer lanes would otherwise eat first.
The mechanism is the state-pruning one: the walk's re-exploration
of the caller's branch tree no longer carries the inlined tails'
stack writes in every compared state, and each callee body is
priced per distinct entry state instead of per flattened site.
The CI supermassive battery is the pinning authority for the
ratchet (the census law's own rule: budgets move on watched-run
numbers); the local numbers above are the A/B the decision rode,
and the shape gate below holds the landed family against silent
regression.

**The shape gate** (the works-not-gimmick law, wired into the
supermassive verifier battery): the census script gained the
`--assert` mode and a pinned shape manifest
(`scripts/supermassive/verifier-subprogram-shape.json`) — the four
user static subprograms by name (hist_record, quic_flow_key,
ring_verdict, ecn_rescue) and the per-enforcer b2b call-site
counts (14 each: six reloc-pending beside eight direct
BPF_PSEUDO_CALL spellings), so a future change that re-inlines a
callee (the `#[inline(always)]` regression) or silently grows the
family fails the battery before the walk budget can drift one
commit at a time — the Z9 growth law's discipline, applied to the
shape the walk rides. Additions fail too: the shape file is the
ratchet, and a deliberate family change updates it in the same
commit. The battery line rides
`scripts/ci/supermassive-init.sh`'s verifier lane beside the
budget census, so the shape and the walk verdict share one lane on
every kernel envelope. The same census fixed its own decoder on
the way (the Z13 instrument read the register byte's LOW nibble —
the DST — for the call's src_reg, a misread invisible while the
baseline carried only reloc-pending sites; the direct-call
spelling the callee family introduced exposed it, and every direct
BPF_PSEUDO_CALL is now counted in its own bucket).

**The gate's first CI firing, and the floor-kernel forensics it
bought** (the shakedown the landing needed — every new gate earns
its first red before its first green means anything): the Z14
commit's own CI run (45180990128) fired the shape gate for the
first time and the gate failed LOUD, exactly as designed — with
`ModuleNotFoundError: No module named 'elftools'` on both verifier
lanes. The census imports pyelftools for its section/symbol/
relocation walk, and the micro-VM rootfs's tools closure
(`python3 iproute2 kmod curl nftables`) never carried it; the
gate's failure mode is loud by design (a shape gate that quietly
skips itself on a missing import is a ratchet that cannot
ratchet), so the fix belongs to the rootfs assembly: the
distro's pure-Python `python3-pyelftools` package rides the apt
line now (no pip lane, no PEP 668 dance), and the census
docstring names its own import contract where the next reader
looks. The same run's D4 byte-identity verdict job (45185192449)
died before `cmp` ever ran — "Can't find 'action.yml' ... Did
you forget to run actions/checkout" — one more member of the
v80.2.0 frontier SEAT's class (a job consuming the local
`./.github/actions/harden-dns` composite without riding a full
checkout; the estate's own law, written in release.yml's seat
comment, now holds everywhere by construction). Both fixes ride
the workflow files, not the gates: the gates named their own
missing parts, precisely.

**The floor-kernel histogram forensics** (the same run's engine
low lane — the honest unknown that stays an unknown): the
histogram live proof failed on the jammy 5.15.0 floor kernel
with the depth read's histogram answering null for the target
row mid-traffic, after gigabytes of bulk loopback traffic —
while the same commit's best-specs lane (newer kernel) answered
`download size samples 3->634`, and the pre-Z14 floor run
(b3bc25e) answered `430->431` on the same kernel, same battery,
same payload lane. The depth read's histogram section answers
null on exactly two branches (the pinned-schema gate at
`src/ebpf/render/depth_json/hist.rs`, or the row absent from
both direction maps), and the bare "answered null" note cannot
tell them apart. The local instrument could not reproduce it:
five independent floor-kernel runs of the exact CI payload
binary (the run's own `supermassive-vm-low` artifact booted
under TCG) — the fresh-attach shape, the `u --all` reload seam
the zombie stage leaves, and the FULL engine battery twice
(SMP=2 and SMP=1, matching the CI low lane's one-vCPU envelope)
— every run answered PRESENT with growing samples (18->24
across legs, 5->9, 6->15), the sampler and the read both alive
on the kernel the CI red came from. The remaining delta is
KVM-speed packet volume (27.8 GB per leg on CI vs 269 MB under
TCG emulation), which no local instrument here reaches. So the
failure path now carries the discriminator
(`_hist_null_facts` in the battery): on a null, the note names
the branch with the kernel's own facts — the pinned schema stamp
and the per-direction hist row counts, read through the bpftool
the VM already rides — turning the next red (if one lands) into
a bisected measurement instead of a mystery. The census-first
discipline, applied to a CI color: a walk change is guessed by
nobody, and a red that cannot yet be explained is instrumented,
never named away.

**The discriminator's first red, and the repair it owed** (the
next-red contract's own test, night-depth-cleanup-2C-1): the next
red landed on run 46459077683's push — the engine-low lane and the
C77 lane both failed the histogram row on the same commit, one
green boot apart on the same SHA, and the discriminator's note
bisected nothing: `schema_stamp=unreadable` with
`hist_ul_rows=0`. The forensics found the instrument, not the
sampler, lying twice. The text-mode dump parser anchored on a
line STARTING with `value:` — bpftool prints `key: <hex>  value:
<hex>` on ONE line, so the stamp read could never match, and every
boot since the probe landed had printed "unreadable" regardless of
kernel state. And the per-direction row counts never checked the
dump's exit status, so a failed dump — an LRU map walk racing the
sampler's writers can fail outright on the floor kernel — printed
as 0 rows and read as sampler silence. The repair (both lanes'
probes): the dumps ride bpftool's JSON lane (`bpftool -j`, typed
keys and values, no text shape to drift), every exit status is
checked (a failed dump now says `dump-failed rc=N`, never "0
rows"), and each direction fact carries the bisecting half the
first landing lacked — whether the TARGET's own row is present in
that map (`target-row=present/absent`), which splits the two null
branches directly: a schema stamp under 35 with target rows
present is the load path, rows absent with the stamp healthy is
the sampler. The C77 lane's forensic sim gained the same facts on
its red rows (its 46459078095 failure printed a bare rc and a
truncated JSON tail — no kernel facts at all), and its patience-law
comment now states the poll window honestly: it is wider than the
stream's drain on purpose, because a booked sample persists in the
row and a settled read confirms it as well as a mid-traffic one.

**The mirror's ledger correction**: the deferred mirror's first
reopen condition — "a walk-cost optimization frees the enforcer's
ceiling" — is satisfied by measurement as of this depth (the
ledger's own ruler: enforce_dl/ul at 141893/133020 leave the
walk under a fifth of the armed budgets, where the 32-branch
ladder's census refusal once measured "Processed 1000001 insn"
against a 666K base). That measurement is what made the landing
possible: the mirror LANDED at night-frontier-Z22 (the owner's
call) with every shape lesson the refusals taught, and the tail's
own walk price is the ledger's next row to name (the growth law).

**Why never-done**: no per-app bandwidth limiter in this class
ships its verdict path as priced bpf2bpf callees — and none
carries the two-sided instrument that made the landing honest:
a walk ledger (Z9) that pins the verifier's own cost, and now a
shape gate that pins the codegen shape the walk rides. The
lesson the load census bought is the entry's second product: the
kernel's subprogram ABI is one machine word wide at every
crossing, and the estate now has that law written where the next
lane will read it.

## night-frontier-Z15 — the gigi census (D14): the magnitude law lands, the floor pulse is priced

Two disciplines, one depth. The proof layer's lemma-decomposition
craft (the "gigi theorem" — the obligation reformulated until the
solver decides, one tooth at a time) ran its first full census over
the two residues the tier carries; the kernel-floor watch (the LTS
pulse) ran its first scheduled sweep and priced the event it found.
Both products are measured, never guessed — the Z12 law, twice over.

### D14a — the gigi census: the credited whole's magnitude law rises to for-all

The census instrument: every candidate tooth a standalone harness
over the REAL law bytes (the #[path] include discipline, unchanged),
measured solo on the pinned kani 0.68.0 / CBMC 6.11.0, the 2-CPU
4 GB census sandbox — the conservative bound against every hosted
runner — under the 15-minute estate ceiling. The instrument was
calibrated BOTH directions before any verdict was believed: a
deliberately false bound on a constrained domain refutes in 0.10 s
with a concrete counterexample (VERIFICATION FAILED, the red path
proven live), and every decided verdict reproduced across runs.

The measured teeth, residue one (the credited whole's magnitude
law, `whole <= rate + burst`, the wall-class-2 record Z12 left):

| the tooth | the shape | the verdict |
|---|---|---|
| the direct obligation | the law as written, solo harness | **DECIDES — 2.07 s, 17 VCCs, zero failures** |
| the direct obligation, standing harness | the law added to the refill theorem | **DECIDES — 2.42-2.48 s, 31 VCCs** |
| the composition lemma | teeth imply law, pure comparison | **DECIDES — 0.029 s** |
| the threshold tooth | whole <= 2 x burst | UNDECIDED at the 570 s local ceiling |
| the rate tooth | whole == burst or whole <= rate + 1 | UNDECIDED at the 570 s local ceiling |
| the negative control | a deliberately false bound, constrained | refutes in 0.10 s (the calibration) |

The headline is the inversion the discipline exists to catch: the
record said the law was wall class 2 (multiply-monotonicity, "the
exact circuit class the probes measured undecided") — and the
DIRECT obligation on the post-Z12 bytes decides in two seconds.
The Z12-era probes had measured the derivation CLASS (elapsed <= NS
implies elapsed x rate <= NS x rate — two full symbolic
multipliers, a genuine grind) and the residue verdict generalized
from the neighboring class to the obligation. But the Z12
split-multiply restructure had already replaced the obligation's
own circuit — the product assembles from two cap-bounded
multiplies and the solver never needs the monotonicity algebra at
all. The Z12 lesson sharpened itself: a residue verdict is
re-censused against the CURRENT bytes before it is believed,
because a code change underneath a census can retire the wall
without a sound. And the census's second inversion: the FACTORED
teeth are harder for this solver generation than the assembled law
(the threshold and rate teeth both grind past the local ceiling
while the full obligation decides) — the inverse of the Z12
experience, where only decomposition fit. The map for the next
solver generation: the composition lemma (0.029 s) is the socket;
a future release that decides a factored tooth plugs it in with
zero further work.

The landing: the standing refill theorem
(`refill_credits_is_total_and_domain_bounded_for_all_inputs`) now
carries ALL THREE output laws for-all — the fraction domain, the
credited whole's magnitude, the zero-window credit — over the full
unbounded u64 rate domain, hostile persistent-map state included.
The assert rides the existing matrix job (no new CI seat, the
twelve-harness tier shape unchanged, the refill theorem's content
grown); the sampled twin keeps hammering the law 4096 cases per
run (the defense-in-depth shape, two instruments one law); the
rootless boundary vectors hold the edges as they always have. This
is the deferred-value conversion the Z12 record priced: a residue
rising to for-all is a theorem gained with zero churn — the
proptest harness, the boundary vectors, and the law bytes are all
exactly what they were; only the verdict tier moved.

Residue two (the Z10 emission conformance seat): the per-path
decomposition census measured three engine teeth — the idle
fast-path law (identical frame at identical geometry answers zero
bytes, no model application), the first-paint conformance (the
reset path alone, the standing theorem's first half), and the
batch law over the steady-state hop (one write per frame, no
model) — plus three per-token model teeth (content-commit,
erase-below, MoveTo). ALL of them exceed the census box: the
engine teeth die in the kernel's OOM (the same class the
2026-11-21 census recorded — the engine's symbolic heap, invariant
to domain dimensions, now measured INVARIANT TO PATHS TOO: even
the zero-byte idle path carries it), and the model teeth blow past
the unwind and VCC budget in the Vec machinery (1980 VCCs after
slicing, unfinished at the 300 s triage ceiling). The seat
therefore STAYS stood down, by measurement, with its named levers
unchanged — per-loop unwind annotations on a future toolchain
generation, a behavior-preserving proof-friendly indexing form
inside the engine, or the engine-side decomposition a future
solver generation can afford. The watch that guards the tier's
economics: the pinned kani 0.68.0 (2026-09-16) remains the LATEST
release as of this census (2026-11-24) — no free solver
generation arrived; the pin is current, and the next release is
the census's next scheduled re-run.

### D14b — the kernel-floor watch: the LTS pulse priced

The maintenance-mode contract names "kernel compatibility" one of
the three legal roads, and the watch is how that road is walked:
net-next read as rung events, each event priced through the
estate's own instruments. The first sweep (2026-11-24):

- **The ledger ratchet (the priced event).** The Z14 callee rung
  left the head envelope's walk budgets at the Z12 numbers with
  the collapse measured beside them; the watched run
  (45209186940, the Z14d commit's own CI) measured enforce_dl
  141893 / enforce_ul 133020 against the 666635 / 706129 pins —
  and the ratchet law's "encouraged follow-up" executed in Z15a:
  both pins lowered to the measured numbers with the run named in
  each row's history. The growth law now guards the COLLAPSED
  shape — any future walk growth above a fifth of the old budget
  fails the battery on every kernel envelope run. The other four
  rows measured exactly at their pins and did not move.
- **The rung facts that moved (recorded where they live).** The
  ACK-clock census table gained the v6.15 facts —
  `bpf_getsockopt(TCP_BPF_DELACK_MAX / TCP_BPF_RTO_MIN)` (the
  delack knob's READ side, new since 6.15) and the
  `TCP_DELACK_MAX_US` / `TCP_RTO_MIN_US` uapi sockopts — with all
  four reopen conditions re-verified CLOSED against torvalds/master
  (mainline 7.4-rc3): the 200 ms ceiling still binds both setter
  arms, no per-ACK sock_ops callback exists, `bpf_tcp_send_ack`
  remains unreachable from every func_proto table, and the BPF
  setsockopt allow list still carries no QUICKACK-class member.
  The record rides ACK_CLOCK_HYPOTHESIS.md section 7b — the
  hypothesis's rejection is now a standing watch, not a snapshot.
- **The LTS span asset (the claim kept alive).** kernel.org's
  longterm list still carries 5.15 (5.15.225, 2026-11-06) — the
  documented floor is a supported line, not archaeology — with
  6.1 / 6.6 / 6.12 / 6.18 beside it and 7.3.5 stable / 7.4-rc3
  mainline above. The span's both ends are CI-proven per push
  (the jammy 5.15.0 floor lane; the best-specs envelope's
  7.3.0-11-generic), and the compatibility matrix gained its 7.3
  row — the dynamically-resolved latest kernel the supermassive
  battery has been measuring green since the ledger's arming
  census. The BPF token deferred entry carries its first dated
  watch note: the delegation model is stable (Incus/LXD ship it),
  neither reopen condition moved. The capability ladder itself did
  not move — all ten rungs the objects consume sit at or under the
  then-5.15 floor (the 6.6 LTS floor since night-before-newyear-1
  sits a rung above the same table), and net-next through
  next-20261118 grew nothing the
  lanes consume above it. The watch's own honest shape: most
  sweeps find nothing, and the finding is the value — an LTS claim
  that is re-verified against the moving kernel is an ASSET; one
  that is merely old is a liability.

**Why never-done**: no per-app bandwidth limiter in this class
re-censuses its proof-layer residues against the current bytes
(the residues most estates never name at all), and none prices its
kernel-floor claims through its own watched-run ledger — the LTS
span as a ratcheted, CI-proven contract rather than a marketing
line. The two disciplines are one habit: measure before believing,
re-measure before re-believing, and record the number with the
name of the run that produced it.

## night-frontier-Z16 — the field sensor (D15) and the booking law (D16)

Two disciplines that are not engineering: one turns the owner's
daily use into a standing instrument, the other names the claim
process as the estate's sellable asset. Both are documentation of
work the tree has already done — the harvesting backfilled from
the record, the law codified from retirements already kept — which
is exactly what makes them honest: nothing here is promised, only
recorded.

### D15 — the field sensor: field-evidence harvesting made durable

The estate's two most valuable deferred items wait on field
evidence, not code: the emit-on-change histogram (-9000m) reopens
on "field measurements across real traffic shapes", and the bypass
three-way (D6) reopens on "a user-reported bypass class the
interface-only delta demonstrably cannot see". The sandbox cannot
fabricate either — a KVM leg has no opinion about a real browser
session's histogram drift, and a witnessed miss is by definition
unscripted — so the only honest source is the owner's own machine
in daily use. The sensor was always free and always running; what
it never had was a ledger, so the evidence evaporated at 2 a.m.
and the reopen conditions' corpus stayed empty by bookkeeping, not
by absence.

[FIELD_EVIDENCE.md](FIELD_EVIDENCE.md) is that ledger: the watch
table (the two reopen conditions quoted verbatim from this page's
deferred rows — the conditions stay owned here, the log owns only
the evidence), the five-field entry format (date, observation,
instrument, home, disposition), the harvest protocol (record the
anomaly the same day; run the existing harnesses —
`quota-saver-ab.sh`, `ee-resource-bench.sh` — when a workload
class changes, never on a clock), and the graduation rule (an
entry satisfies a watch target by a dated update to the deferred
row naming the entries — the same pattern the Z14 mirror update
set — and the reopen itself stays the owner's call).

The founding entries E1-E5 are backfilled from the record the tree
already carries, and they are the proof the format works: the
2026-10-07 live bug-hunt session (four finds, four closures), the
2026-10-28 blocked teardown (the `__pycache__` class), the
2026-11-06 bounded-pair ~0% finding (the workload condition of the
whole quota-saver claim), the 2026-11-07 campaign day (the
five-rate curve, the 200kb-on-Brave session that made the bypass
audit name its band, the floor-bound window), and the 2026-11-09
masterclass — the owner's live readings that retired two bookings
at 36.8x and ~25x over, caught by daily use after every mechanism
the estate had blessed them. That last entry is the sensor's
calibration: field evidence is not a nice-to-have beside the
harnesses; it is the instrument that has caught what the harnesses
missed.

### D16 — the booking law: the claim process named as the asset

The claims ledger maps every public claim to the mechanism that
verifies it; what it never wrote down is the door every row passes
through first. [CLAIMS_VERIFICATION.md](CLAIMS_VERIFICATION.md)'s
booking-law section is that door, codified from the masterclass:
every number the estate publishes must carry the physics it owns
(the named mechanism a reader can derive, not "the formula looked
conservative"), the conservative pole (errs LOW, never high — and
when the honest booking is zero, zero ships), and the retirement
door (the named instrument whose reading kills it, with the
promise to run it). The v28 pair each named a conservative pole
and each over-claimed an order of magnitude anyway — the law's
lesson is that a pole is not a decoration, it is a contract, and
the audit that breaks it is an asset.

The law's six enforcement seats are all real, runnable, and
CI-enforced — the append-only layout walk (retired words read zero
at pinned offsets forever), the one-for-one booking pins (the sole
live counterfactual books exactly the delivered marks, never a
modeled multiple), the render-contract pins (the total is the live
booking alone, the honest "(est., counterfactual)" label), the
wire-truth door (the A/B harness — the booked number is never the
claimed saving), the dated-immutable record gate (retirements stay
on display, indexed), and the golden-vector ratification law. The
section's close names the commercial truth the owner's licensing
conversations already price: what a buyer buys is not the binary
but the claim process that survives its own audit — the ledger,
the dated-immutable trail, the vectors, and two graves on display.
A vendor with no graves has either no audits or no honesty.

**Why never-done**: no limiter in this class runs a standing
field-evidence ledger for its deferred items (most estates never
name their deferred items at all, so their reopen conditions can
never be satisfied — only abandoned), and none publishes a claim
law whose graves are the proof it is enforced. The two disciplines
are one posture: the evidence that would reopen a deferred item is
harvested before it is needed, and the numbers that survive are
the ones that can be killed.

## night-frontier-Z17 — the interleaving theorem (D17): the budget core proven for every schedule

The estate's proof tier had twelve theorems strong, every one of
them a single-threaded law: the refill totality, the clamp family
over hostile state, the consume sufficiency, the ring pair, the
margin erosion — all for-all over INPUTS, all silent over
SCHEDULES. The SMP hammers hammered sample interleavings; the
concurrency space itself — for every CPU interleaving of the CAS
draw / refill / debt pay / generation belt / NOEXIST init on the
same bucket, no corrupt state is reachable — stayed a sample
class. This rung closes that: the budget core is now proven for
every schedule, by a theorem shape the tier never had.

### The physics

`proofs/src/interleave_model.rs` + `interleave_segments.rs` +
`interleave_actors.rs` build a two-CPU model whose scheduling unit
is the SEGMENT — one observation phase plus at most one RMW/write,
the granularity at which the kernel's verbs are actually
preemptible (a volatile read feeding a later CAS is its own
scheduling point: the stale-observation window is the race the
boost-38 discipline exists to survive). Every segment calls the
dual-compiled primitives themselves — tokens_cas, tokens_fetch_add,
draw_stamp_take, gen_stamp_read/write, refill_credits, the debt
pair — the same bytes the kernel object builds. Two restatements
exist and are pinned, never hidden: the ecn word twins (private in
the core, restated verbatim, fidelity-pinned) and the draw/belt
program orders (the aya-touching halves, not includeable by the
proofs package's core-only law — their sequencing is pinned by the
segment bytes plus the sampler, the boundary stated in the model
header). The anti-gimmick instrument is the FIDELITY PIN: for all
inputs, each verb's actor run with nothing interleaved reproduces
the kernel function's own final state exactly — a machine that
restates instead of proving the bytes fails there, and the
property tier hammers the same equivalence per-push (4096
shrinkable cases per law, plus the chain pin — kernel == driver ==
actor). The fidelity tier's own census retired one lemma with
the record honest (the forward-clock refill lemma: two
refill_credits division pipelines the solver will not
common-subexpress; the backward-clock lemma stands verified, the
forward rides the sampled tier) — the full census, the two
findings, and the domain boundaries live in
[docs/research/NIGHT_Z17_INTERLEAVING_CENSUS.md](research/NIGHT_Z17_INTERLEAVING_CENSUS.md).

### The theorem

The schedule space is unbounded, so the proof is INDUCTION, not
enumeration: a corrupted reachable state implies a first
invariant-failing segment from a P-satisfying state, so
machine-checking that EVERY segment preserves P from EVERY
P-state (kani::assume(P) — the induction hypothesis, stated) proves
every interleaving of every length preserves P at every point.
The single-step tier quantifies over a conservative
over-approximation of the reachable schedule class (it admits
orders no verb's program order produces — green covers the real
coroutine schedules a priori), and the sampler exercises the
coroutine-shaped schedules directly (two actors, an adversarial
bit stream, the invariant asserted after every micro-step). The
invariant P is the "no corrupt state" claim made checkable — eight
laws, the ledger the exact conservation move: the token stock
accounted to the byte through every credit, burn, spend, pay, and
draw half in flight; the debt word capped; the leaf's taint split
exact; the belt's dead law; the stamp bound; the fraction domain;
the absent slot; the stamp provenance.
That ledger IS drr.rs's own headline — "DRR redistributes the
budget, it cannot create one" — as a machine-checked law, and it
is the no-lost-refill / no-debt-double-pay lemma pair the budget
core never had at the for-all tier.

### The finding the instrument filed

The theorem tier did not just verify the bytes — it
falsified one of the claims the kernel then shipped, with a
witness. The pre-patch generation belt's stamp write was
unconditional after its zeroing CAS: `let _ = tokens_cas(bkt,
stale, 0); gen_stamp_write(...)`.
Under an adversarial interleaving — a racing spend's remnant or a
racing draw's in-flight credit moving the stock between the belt's
read and its CAS — the zeroing loses, the discard swallows the
failure, and the stamp write certifies a dead remnant as
current-budget tokens: spendable forever, one belt episode wide,
bounded by the leaf's stockpile. The conservation ledger holds
throughout (the surviving tokens are real budget, never minted);
the violation is the certification, not the conservation — exactly
the class the belt exists to close. The witnesses are pinned
deterministically in `interleave_laws.rs` (both classes, shrunk to
hand-built schedules — the PRE-PATCH record, kept as the
falsification that drove the byte change), the sampler carries
the statistical pin (the violation class is reachable under
random schedules), and the GATED stamp segment — the six-line
close — refuses to certify an unzeroed stock and re-fires on the
next packet. The close's own landing arc is the rung's second
finding, and the estate's own gates wrote it: rung 4 (owner-approved,
2026-11-24) landed the re-observing form — the stamp write also
requiring the stock to re-observe zero, carrying the full law P4
with its own preservation theorem — and the live e2e lanes went
RED on the sustained-throughput rows the model cannot see: the
jammy sustain median 56% -> 11%, noble 62% -> 12%, the alpine
non-binding overhead +51.9% with zero drops — under sustained
delivery the stock moves through the re-observation, the belt
never converges, and it keeps zeroing freshly drawn budget. Rung 8
re-shaped the shipped bytes the same day to the zeroed-verdict
gate (the stamp lands when the zeroing CAS won or the stock read
zero): the stockpile-bounded class stays closed (a lost CAS
never certifies the remnant it failed to zero — the witness flips
green), the convergence restores the pre-patch timing (the live
lanes green again, the jammy sustain median 83%), and the form
carries ONE named residual — a racing draw's in-flight credit
inside the belt's write window, bounded by one armed take (the
quantum), the two-word atomicity floor itself — with the
conservative preservation theorem
(`every_shipped_belt_segment_preserves_the_conservative_laws`) at
the kani tier, while the re-observing QUIET form stands beside it
as the certified-but-unshippable certificate
(`every_quiet_belt_segment_preserves_the_full_laws`) — the full
close, priced. The estate's budget gate priced the landed shape on
the head kernel: the enforcer's walk measured 141981 / 132960
verified_insns — the dl row raised +88 per the growth law (run
45370360921, the gated verdict's honest price), the ul row
ratcheted to the measured number (run 45374359811), both histories
named in the ledger. A second, smaller finding came from the law's own precision:
the single-step tier caught the mutation's catch-up corner (a
hostile genesis stamp the live generation can land on, in the
over-approximated pre-state space) — closed not by a quiet assume
but by naming the stamp's provenance as law P8 (a stamp that ever
moved is a belt write, at or under the live generation), the same
honesty discipline the carve-outs above carry. The honest claim
since the re-shape: the belt's zero claim holds at quiescence for
every schedule, the stockpile-bounded certification class is
closed in the shipped bytes, and the quantum-bounded in-flight
window remains — named, bounded, priced, and recorded (the
legacy witnesses and the ungated family's sampler statistic kept
as the falsification record).

**Why never-done**: no limiter in this class — not the Cilium
family, not the qdisc/sch_cake family, not any eBPF policer tool —
publishes an exhaustive interleaving theorem for its kernel
concurrency core. The industry standard is load testing and
fuzzing: samples, forever samples. The claim this rung banks is
narrow and honest: the budget core (the words the conservation
law rides) is proven for every schedule, not a sample — with its
instruments' boundaries stated (the shaping words' documented
slack, the memory-ordering tier unchecked, the two-word belt's
atomicity floor priced, the live-throughput tier outside the
model and caught by the estate's own e2e lanes), its
falsification on display, its first close falsified by its own
gates and re-shaped the same day, and its final shape landed as
the kernel's own bytes with the residual named — the prebuilt
lane re-pinned behind every byte change. Competitors cannot copy
that claim without building the proof culture first. (The
memory-ordering tier's SOURCE half is checked since night-frontier
Z19. Z36 adds the live x86 census and a conditional transfer for P1 and P2.)

## night-frontier-Z18 — the atomicity-window census (D18): the RMW population of the shipped bytes, pinned

D17 proved the budget core's laws over the segment machines —
the dual-compiled primitives — and named its boundary in prose:
the memory-ordering tier unchecked, the atomicity floor priced.
What nothing pinned was the OBJECT half of that boundary: the
exact BPF_ATOMIC read-modify-write population the release bytes
embed. A regression that re-inlined one CAS into a plain
load/store pair — the boost-38 race class made literal — would
have landed with every gate green: the parity gates hash bytes
but read no semantics, and the theorem would keep holding over a
source tree that no longer compiled to the instructions its
model rides. This rung closes that seam, one law over the Z14
shape gate: the shipped objects are now census-bound on the
atomic tier.

The instrument
([scripts/supermassive/verifier-atomic-census.py](../scripts/supermassive/verifier-atomic-census.py))
is a raw ELF walk — no kernel, no disassembler: the BPF
instruction is a fixed 8-byte record, the atomic family is one
opcode byte (STX|DW|ATOMIC composes to exactly 0xdb) plus the
UAPI imm selector (0x00 add, 0x01 fetch-add, 0xe1 xchg, 0xf1
cmpxchg), and an imm the walk cannot name fails it outright. The
pinned shape
([verifier-atomic-shape.json](../scripts/supermassive/verifier-atomic-shape.json),
asserted on every supermassive leg beside the Z14 subprogram gate)
reads: the limiter carries 244 atomic RMW instructions — .text
13 add / 10 cmpxchg / 2 fetch-add / 1 xchg (the shared callees
ring_verdict, ecn_rescue, quic_flow_key, hist_record carry both
enforcers' reach), the ingress and egress program sections 23
add / 77 cmpxchg / 9 fetch-add each (the verdict path's whole
RMW population: window ownership, token deduction, the debt
pair, the belt gate, the draw stamps, the credits, the booking
counters) — and the observer carries 6 (the four counter maps'
fetch-adds plus the first-packet bookkeeping, the
NIGHT-improve-29 ISA convergence pinned in place).

The anti-gimmick record, run before the gate landed: the decode
was cross-validated two independent ways (bit arithmetic against
the UAPI ABI, and a differently-shaped whole-object opcode scan
whose totals the per-section counts sum to exactly — capstone's
extended mode was measured mislabeling imm=0xf1 sites as xadddw,
which is precisely why the census decodes raw bytes and leans on
no disassembler); and three negative tests each failed as
designed — a pinned-count drift (red, named), a one-byte
mutation of a real cmpxchg site to a plain store (red, with the
exact arithmetic `cmpxchg sites 9 != pinned 10`), and a missing
object (exit 2). The one-byte mutation test is the rung's own
falsification story in miniature: the gate that rides the
battery is the same gate that caught the boost-38 regression
class made literal on the real object.

**Why never-done**: no limiter in this class pins the atomic
instruction population of its shipped kernel objects — a
release's concurrency discipline is stated in prose and trusted
to the compiler, never enforced against the artifact. The
honest boundary stands as D17 drew it: the census prices what
the bytes CARRY (the single-instruction atomicity the ISA
guarantees), not the scheduling semantics between them — that
tier is the interleaving theorem's, over the same primitives
these are the compiled forms of; the two-word atomicity floor
remains named, unclaimed, and the memory-ordering tier's source
half is the next rung's ground (night-frontier-Z19 below).
The full record — the decoder validation, the pinned counts,
the negative tests — lives in
[docs/research/NIGHT_Z18_ATOMICITY_CENSUS.md](research/NIGHT_Z18_ATOMICITY_CENSUS.md).

## night-frontier-Z19 — the ordering-tier census (D19): the source's Ordering discipline, pinned

D17 named the boundary ("the memory-ordering tier is unchecked")
and D18 pinned the object half one tier down, repeating the same
sentence at its own edge. What no instrument pinned was the
ORDERING tier itself: the `Ordering::` arguments every RMW call
site in `ebpf/src/` carries — the strongest memory-ordering
discipline each site is allowed to claim. A regression that
lowered one window-ownership CAS from `AcqRel/Acquire` to
`Relaxed/Relaxed` (one copy-paste away: the seed clamp already
spells it) would pass every gate D17/D18 built — the object
census counts methods, not orderings; the theorem holds over a
model whose premise the source no longer satisfies — and land
silent. This rung closes that seam at the tier where it lives:
the source.

The instrument
([scripts/supermassive/verifier-ordering-census.py](../scripts/supermassive/verifier-ordering-census.py))
is a raw source walk — no kernel, no ELF, no dependencies —
pinning two things against
[verifier-ordering-shape.json](../scripts/supermassive/verifier-ordering-shape.json):
every RMW site's (file, line, method, ordering signature) — 34
sites today, the six `AcqRel/Acquire` CAS pairs (window
ownership, sufficiency-verified deduction, the exported
tokens/stamp primitives, the debt charge, the ring stamp) being
the synchronizing family whose success establishes the
happens-before edge the protocol's correctness rides (x86-64 TSO:
the locked RMWs include memory XCHG with or without an explicit
prefix, as checked in Z36) — and the
volatile population per file (56 forms: the READ_ONCE/WRITE_ONCE
discipline, the load/store half's whole footprint, definitions
with uses). A reconciliation law then marries the two tiers: the
source's method families must descend to D18's object pin
(cmpxchg/atomic_add+fetch_add/xchg), so neither tier can drift
while the other holds — the source and the bytes meet at a
number.

The anti-gimmick record, run before the gate landed: seven
negative tests, each red as designed — an ordering lowered on a
real site (exit 1 with both signatures named), a site removed, a
new RMW site in an otherwise-empty file, a missing file (exit 2),
a ghost pin row, a volatile form demoted to a plain deref, and
the comment-stripper trap the first negative run exposed
(`A/**` prose inside a `//` comment opening a phantom block
comment that blanked the rest of the file — the instrument had a
hole exactly where no test was looking; the stripper now consumes
line comments first and the counts were re-verified against
grep ground truth before the pin landed).

**Why never-done**: the ordering tier is stated in prose and
trusted to the compiler everywhere else — no tool in this class
pins the memory-ordering discipline of its datapath source
per-site, and none binds the source tier to the object tier at a
number. **Boundary.** Z19 pins the source. Z36 measures the x86-64 JIT
and transfers the token and debt invariants under explicit premises.
Full observation-preserving replay remains open. The full record — the happens-before
argument, the pinned shape, the seven negatives — lives in
[docs/research/NIGHT_Z19_ORDERING_CENSUS.md](research/NIGHT_Z19_ORDERING_CENSUS.md).

## night-frontier-Z20 — the tightness theorem (D20): the lower bound, machine-checked

Every record in this ledger proves the protocol CORRECT — Z17
over every schedule, Z18/Z19 over the objects and the source.
None had ever pinned the other side: that the protocol is
TIGHT. "Correct" is an upper bound — what the shipped form does
hold. "Tight" is a lower bound — what every CHEAPER form cannot
hold. The enterprise question the IP tier names ("why can't a
competitor build it cheaper?") is a lower-bound question, and
until this rung it was answered in prose. Now it is answered as
a pair of machine-checked theorems over the same segment
machines the Z17 family rides:
[proofs/src/kani_tightness.rs](../proofs/src/kani_tightness.rs),
eleven harnesses on the pinned kani 0.68.0 / CBMC 6.11.0.

**Part A — the belt cannot be one-word.** The candidate space is
the census class the architecture can express (the gigi
discipline, one tier up): every ONE-WORD belt form — every belt
that touches only the generation stamp word. Three exhibits
exhaust the family, each a deterministic witness under the
racing-remnant adversary (a stale-stamped leaf, a positive
stock, one draw credit landing between the belt's observation
and its write): the ungated form (the pre-patch bytes, Z17's
finding restated as the lower bound's first row), the
mismatch-gated form (the strongest one-word form short of
reading the stock — the gate fires on the mismatch, the stock is
unseen), and the stamp-reread form (two stamp reads, still no
stock read — the credit does not move the stamp, so the re-read
changes nothing). Every one-word form is blind to the stock
word; the blindness is the violation: P4 breaks in all three,
the ledger P1 holding throughout. THE CONTROL makes them a
theorem: under the same adversary the shipped two-word belt's
zeroing CAS loses (the racing credit moved the stock), the
verdict-gated write refuses to fire, the leaf stays
stale-stamped — P4 holds outright through the refusal, and the
separation from the exhibits is exact (the shipped form's named
residual is the two-word atomicity floor, quantum-bounded, NOT
the racing-remnant class).

**Part B — every layer of the six-layer verdict path is
load-bearing.** One ablation witness per layer, each checked at
the tier the layer's own history measured it: the seed clamp
(the minted budget — a hostile 2^63 stock collapses to the
burst, the ablation would spend it unsighted), the
window-ownership CAS (boost-38's double-credit class — the
second taker loses on the same stale observation), the
sufficiency-verified consume (the resurrected-deduction class —
the stale-armed second consume loses, the stock reads exactly
one deduction), the ECN debt pair (the lost-update class — the
stale-armed second charge loses, P2 holds), and the window gate
and ring booking (the standing during/ring theorems'
contrapositives, anchored by totality controls — the ablation
removes a branch the contract promises, v9's
invisible-enforcement class's mirror).

**The calibration, run before any verdict was believed** (the
gigi discipline): both negative controls refuted in ~0.2 s with
concrete kani counterexamples — the control's claim flipped
("the gated belt stamps the racing remnant", FALSE) and exhibit
A1's claim flipped ("the ungated form preserves P4", FALSE).
The harnesses bind to reachable states; the lower bound is a
checked falsification, never an existence claim.

**The trade, stated at both ends**: the two-word belt's marginal
cost over any one-word form is one volatile read plus one CAS
site (the Z18/Z19 pins' own numbers — not re-measured); the
exhibits show what removing them buys (the racing-remnant class,
back); and the quiet belt (Z17 rung 4) stands as the certificate
that the window cannot be closed COMPLETELY at any instruction
cost on this ISA without paying the live lane's measured
throughput price. Smaller is impossible; complete is
unshippable; the shipped form is the priced optimum between them.
**Why never-done**: no limiter in this class has ever published
a matching lower bound — correctness claims are prose, and none
is enforced against the design space. **The honest boundary**:
the theorem is over the EXPRESSIBLE class (the one-word family,
the six shipped layers), not over all conceivable protocols —
a three-word form, a different ISA, or a scheduler change is
outside the claim, and the upper bounds' homes stay the standing
theorems (Z17, Z12/Z15) — the tightness claim is the PAIR, and
the pairing is the boundary. The full record — the shape, the
six-layer table, both calibrations — lives in
[docs/research/NIGHT_Z20_TIGHTNESS_THEOREM.md](research/NIGHT_Z20_TIGHTNESS_THEOREM.md);
the committed record is
[verifier-theorem-ledger.json](../scripts/supermassive/verifier-theorem-ledger.json),
kept in lockstep with the tree by
[verifier-theorem-gate.py](../scripts/supermassive/verifier-theorem-gate.py)
(a harness renamed, an exhibit dropped, a layer row removed, or
a workflow listing deleted fails the supermassive battery).

## night-frontier-Z21 — the proof-carrying release (D21): the evidence ships with the binary

The sig ladder (night-signature-advanced-1) already stamps build-time
digests of the eBPF objects (D4, night-depth-hardening-Z2). But the
release carried no PROOF: the census pins (Z13 subprogram, Z18
atomicity), the ordering pins (Z19), the verifier budget ledger (Z9),
and the theorem ledger (Z20) lived only in the repo — a binary on a
user's machine carried no evidence, and a pack shipped beside it (if
it shipped at all) carried no seal. This rung closes the chain end to
end: CI verifies the theorems -> the certified pack is committed
(five JSONs under scripts/supermassive/) -> the build seals the pack's
bytes (`ZYNTRALIUM_PROOF_PACK`, one blake3 over a canonical length-framed
concatenation — [build/proof_pack.rs](../build/proof_pack.rs)) -> the
release tarball carries `proof-pack/` (the flat-3 invariant amended
deliberately, in the same commit as the row that verifies it) -> AT
RUNTIME `zyntralium sig` D4 re-verifies the pack it finds against the
seal ([src/info/proof_pack.rs](../src/info/proof_pack.rs), the release
layout `proof-pack/` beside the binary first, the checkout
`scripts/supermassive` second, every failure naming its path —
`the evidence beside this binary is not the evidence its build
certified`, both digests named). No new subcommand: the existing `sig`
surface is deepened, the D4 row extended — the same law the eBPF
object digests carry, one tier up the stack. The pack is repo
evidence, not eBPF evidence, so the row rides no feature gate: a
dormant build carries the same proofs a source-built one does.

**The calibration, all three cases proven LIVE against the real
binary** (dormant and prebuilt-ebpf lanes): GREEN (the pristine pack
re-verifies, the sealed digest equal to the probe's INDEPENDENT
recomputation — [verifier-proof-pack-test.py](../scripts/supermassive/verifier-proof-pack-test.py),
one law three homes), TAMPER (one budget row flipped on disk, 142818
-> 142819 — the SAME binary answers SIGNATURE: TAMPERED, both digests
named; a decorative stamp cannot tell an edited pack from a pristine
one), RESTORE (green again, no residue). The unit tier carries the
same walk in-process (the flipped-byte witness, the adversarial-content
framing test, the absence test); the battery probe runs the three
phases in the VM against the binary the lane installed, with
`python3-blake3` in the guest rootfs (the pyelftools law: apt installs
it whole, no pip). **Why never-done**: no limiter in this class ships
its verification evidence as a sealed, tamper-evident artifact the
BINARY itself re-verifies at runtime — "open source bisa dipelajari,
license untuk jadi produk" becomes "bukti ikut kirim sama binary", the
exact claim an enterprise buyer's due diligence can check on the
installed artifact, offline, with `zyntralium sig` alone. **The honest
boundary**: the seal proves the pack's BYTES are the ones the build
sealed — it does not re-run the theorems; the solver verdicts stay the
CI lanes' own, and this is the release-side binding of "the evidence
I carry is the evidence those lanes certified". The full record — the
canonical law, the resolution order, the tarball amendment — lives in
[docs/research/NIGHT_Z21_PROOF_CARRYING_RELEASE.md](research/NIGHT_Z21_PROOF_CARRYING_RELEASE.md).

## night-frontier-Z22 — the mirror lands (the owner's call): the datapath publishes its own per-packet tax

The ask is the estate's oldest deferred rung (night-frontier-Z6, the
first entry below): **the enforcement's own verdict-path wall time,
sampled by a 1-in-1024 per-CPU tick and published in the JSON
surfaces that already exist** — the one number no other limiter in
the class publishes. The live leg had refused three shapes, each its
own signed lesson (the 32-branch log2 ladder against the 1M walk;
the clz law still tipping a FULL 666K budget; the func_info premise
resolved by the Z13/D11 census). Night-frontier-Z14 measured the
walk room open (141893/133020 against the armed budgets). The owner
called the reopen. This rung lands it — and every lesson from the
refusals is a shape law in the landing, not a footnote.

**The shape that dissolves the Z6-era wall.** The tail rides the
enforcement WRAPPER (bin/limiter.rs enforce_dl/enforce_ul) — the one
convergence point of the verdict path: every one of try_enforce's
thirteen verdict exits (allow, drop, ECN mark alike) flows through
the single call, so the sampled cost measures the WHOLE per-packet
verdict, not a lane of it. The start time is captured at the entry
ONLY on the sampled arm (a packet that does not sample pays one
per-CPU map RMW, the NIGHT-lts-2 cheapest-op rule) and carried in
MAP MEMORY — a per-CPU scratch slot, never a register. That is the
load-bearing shape: a register (or stack slot) carried across the
verdict lattice's thirteen exits multiplies the verifier's compared
state — the exact wall the Z6-era census named when the clz tail
tipped the 666K walk — while map memory rides outside the state
lattice. The sampled record rides the b2b callee family's shape
(`#[inline(never)]`, one walked copy for both programs, the Z14
law), and the sampled check lives INSIDE the callee's own frame —
the LLVM stack verdict during the landing's first local build
("the BPF stack limit is exceeded" on the branch-in-caller shape)
named the frame discipline that landed: the caller keeps every
byte it owns for the verdict path. The clz bucket law (four
instructions, the C77 fix), the branch-free record law, the row
shape (264 bytes: 32 log2 buckets + the exact mass; sum(buckets)
IS the count, the Z1 structural law; no min/max words, the bounds
ride the buckets) — the preserved law file's laws, byte-identical,
now production twins: the kernel half (ebpf/src/selfcost.rs) and
the userspace mirror (src/ebpf/limiter/selfcost.rs), the pins
compiling both (the preserved test-tree asset wired, its file
retired).

**The publication surface, exactly as designed (the Z6 audit's
position).** Machine-scope: the enforcement cost is the MACHINE's
verdict path, not one cgroup's — the folded per-CPU rows ride the
depth document's tail beside bypass_audit (`ee --depth
--print-json`, the `self_cost` key) and the status document's tail
(`status --print-json`), one JSON shape, one writer, both surfaces,
null while no packet has sampled (the honest absence, never
zero-as-fact; the text surfaces carry the one-line machine read
with the >= / < prefixes the bucket-bounded bounds owe). Schema
v36 (the three additive per-CPU maps — self_cost_dl/ul published,
selfcost_scratch datapath-internal, the hist_sample_tick
contract): a pinned v35 object lacks the maps entirely, the
forced reload re-pins the full v36 set.

**The falsification gate stays the owner's own.** The tail's walk
price is measured, never asserted: the Z9 verifier budget battery
prices enforce_dl/enforce_ul on every push, the floor lane loads
the objects on the 6.6 LTS kernel (the load-proof IS the floor's
gate), and a budget raise names the number and the reason in the
row's history (the growth law — the gems-1 precedents). The
supermassive battery carries the anti-gimmick row: directly behind
the histogram legs' bulk traffic (the volume law — the sampler
records every 1024th enforcement packet per CPU, so the rows ride
the only point the battery's own physics makes deterministic, the
two ~58 GB legs; the mid-phase traffic measures under one sample's
worth of verdicts, and the battery's FIRST stage answers the clean
status document before any policy loads), the depth JSON's
self_cost block MUST carry sampled data on BOTH halves —
sum(buckets) == samples, the mean the sum's own division, the
bucket-bounded bounds bracketing it — null there is the JSON-shaped
lie the row exists to catch, and the status document must carry the
additive key at all.

**Why never-done**: no per-app bandwidth limiter in this class
publishes its own per-packet enforcement cost — measured by the
datapath, sealed beside the certified proof pack (Z21), verified
by the battery, pinned by the ledger. "Fast" stops being an
adjective: it is an auditable fact the binary itself carries.

## night-frontier-Z23 — the sampler soundness theorem (D23): the mirror's arithmetic law, for all states

The owner's named candidate for the next depth rung ("Mirror
Sampling Soundness Theorem", the Z22 deepening): the sampler
1/1024 per-CPU has its ARITHMETIC law (sum(buckets) is the
count) pinned by unit tests and by the battery's live rows —
but the law that makes the publication honest at the for-all
tier, that the GATE's admission and the TAIL's re-derivation
admit exactly the same packet stream for every tick state, was
prose in the shape lessons, never a theorem. This rung lands
that tier whole over BOTH production samplers — the histogram's
(hist.rs, since night-frontier-2B) and the mirror's
(selfcost.rs, Z22) — as six kani harnesses over the
path-included law files (the `#[path]` attribute's own include
law) the kernel objects build
([proofs/src/kani_sampler.rs](../proofs/src/kani_sampler.rs),
one matrix seat each in the proofs lane).

**The theorem's six laws.** The gate/tail equivalence (the
load-bearing half is the fresh-slot carve-out's exactness: a
tick the gate incremented reads zero only on the u64::MAX wrap,
and u64::MAX & 1023 != 0, so the carve-out refuses exactly the
never-touched-slot class it exists to refuse — the one wrap
state is NAMED in the harness, never assumed away); the same
gate law over the histogram's member (so a future tail-side
reader inherits a proven equivalence, the emit-on-change lane's
own foundation); the one-cadence family law (the two samplers'
shifts and masks checked EQUAL as constants — the docs' "the
same 1-in-1024 law the estate's samplers carry", never prose
again); the exact admission period (every admitted tick's next
admission is exactly t + 2^SHIFT and NO interior tick admits —
the "1 in 1024" density as a theorem over the mask's
structure, not a slogan); the count law's write half (one
cost_record: exactly one bucket increment and the delta's full
mass, for every row state and every delta — the Z1 structural
law "sum(buckets) IS the count" now has its write side
machine-checked, the count CANNOT drift because the record
law's shape cannot produce a drift); and the bucket ladder's
totality over the full u64 domain (the clz law's for-all
domain, the boundaries' sampled pins now standing beside a
totality theorem).

**The calibration, run before any verdict was believed** (the
gigi discipline, the Z20 precedent): three negative controls,
each claim flipped in a never-committed harness — the
equivalence inverted REFUTED in 0.021s with a concrete
counterexample (the flipped assert failed exactly where the
two laws agree, so the real harness binds to states where
agreement is a claim, never a vacuous pass), the count law
inverted (one record books TWO samples) REFUTED on the
record's own single increment, and the family law inverted
(the samplers ride DIFFERENT shifts) REFUTED by the constants'
equality. All six theorem harnesses green individually under
the pinned kani 0.68.0 / CBMC 6.11.0, each in well under a
second — and the one circuit wall the tier hit is recorded as
its own shape lesson: the count law's first draft folded all
32 bucket words inside the assert (a 32-wide wrapping-adder
chain), and the solver ground past every ceiling on the adder
circuit — the Z12 lemma-decomposition lesson applied one more
tier down (one +1, one +delta, 32 word EQUALITIES: same
obligation, no adder chain, seconds). The fold itself stays
the unit tier's real-row pin (selfcost_core_tests.rs).

**The ledger gate, the Z20 shape applied to the sampler
family** ([verifier-sampler-gate.py](../scripts/supermassive/verifier-sampler-gate.py)
asserting
[verifier-sampler-ledger.json](../scripts/supermassive/verifier-sampler-ledger.json)):
every ledger row names a harness that exists in the theorem
file, every harness in the file carries a ledger row (a new
witness is a review event, never a silent pass), and every
harness rides the proofs workflow (a theorem not run is a
theorem not held) — a harness renamed, a law row dropped, or a
workflow listing deleted fails the verifier battery before the
theorem can drift out from under its own record. Rootless by
nature, it rides the supermassive verifier lane beside the Z20
gate.

**The honest boundary, and the open lane NAMED.** This is an
arithmetic/equivalence theorem over the tick word and the
record law. The STATISTICAL tier — the owner's deeper half
(the lower-bound-on-samples-at-confidence half) — is
open by named verdict, never silently: a concentration bound
needs a distribution assumption the tree refuses to assume
without field evidence (the FIELD_EVIDENCE.md discipline), and
the ledger JSON carries the `open_lane` row stating exactly
that. The equivalence tier IS the foundation the statistical
tier would build on: sampling soundness is the claim the
sampled set is the gate's set; the concentration bounds are the
claim about what the set implies. (Landed at night-frontier-Z33,
D36, its own section below — by the order-statistic route, which
needs no distribution assumption; the concentration route stays
refused.) The full record — the six
laws, the three refutations, the boundary — lives in
[docs/research/NIGHT_Z23_SAMPLER_SOUNDNESS_THEOREM.md](research/NIGHT_Z23_SAMPLER_SOUNDNESS_THEOREM.md).

**Why never-done**: no limiter in this class carries a
machine-checked proof that its own publication sampler is
SOUND — the "1-in-1024 sampled" claim is prose everywhere else;
here it is six theorems deep with three refuted negative
controls behind them and a ledger gate holding the record in
lockstep with the tree on every push.

## night-frontier-Z24 — the mirror's mirror (D24): the instrument prices its own weight

Z22's mirror published the verdict path's per-packet cost — but
every instrument biases its own reading: the mirror's clock
reads, its scratch RMW, and its record writes all sit INSIDE the
window the publication calls "the verdict's own cost". The tool
was quoting itself as work. Z24 closes the observer's observer:
the datapath now prices the instrument's OWN weight per
direction, and the publication carries the corrected pair — the
raw mass with the measured instrument weight removed, its
arithmetic machine-checked for all states, its live shape
gated by the battery's own anti-gimmick row.

**The instrument (schema v37).** Two additive per-CPU maps —
`selfcost_sw_dl/ul` — carry the nested probe's distribution in
the SAME 264-byte `SelfCostRow` shape the outer rows ride (one
distribution shape, one record law, one fold; a second row type
would be a second law to keep in lockstep for nothing). The
probe opens on the sampled arm's own clock read and closes on
the SAME t1 that closes the outer window: one extra clock read
per sampled packet, never two, and the unsampled arm never
reaches it (the NIGHT-lts-2 law holds — a packet that does not
sample pays one map RMW, nothing else). The head before the
probe (the callee's entry, the scratch pointer's resolution,
the tick read, the mask check) stays the NAMED STATIC RESIDUAL —
the verifier budget ledger's own instruction count, never
converted to nanoseconds. The outer window's v36 meaning holds
byte for byte.

**The corrected pair.** `corrected_sum_ns == sum_ns - sw_sum`
and `corrected_mean_ns == corrected_sum_ns / samples`, born only
from a paired population (the sw count must equal the raw
count — a mismatched population is never corrected, it is
named). The raw mean errs HIGH by the full instrument bias;
the corrected mean errs HIGH by the named static residual only.
Neither figure errs LOW: the tool does not flatter itself.

**The measured numbers** (the battery's own Z24 row, the
supermassive engine leg's live traffic — run 49317226182, job
151754923810, the night-frontier-Z24 stage 7 object f1efdbf): the
download half sampled 733 verdicts — raw mean_ns 861, the
instrument's own weight sw mean_ns 78 (9.06 percent of the
published figure), corrected_mean_ns 783 (861 minus 78, the mass
law's arithmetic on the same 733 samples), the upload half
riding the honest null (the loopback legs' upload never sampled —
the row gates on a valid pair, never on both halves' presence).
The
verifier's own walk price rides the Z9 ledger's growth law —
enforce_dl +120 states (143228 vs 143108, +0.08 percent),
enforce_ul +320 (134599 vs 134279, +0.24 percent), both rows
raised in the same commit with the number and the reason named
in the history, job 151754923772.

**The for-all tier** ([kani_selfweight.rs](../proofs/src/kani_selfweight.rs),
three kani seats in the proofs lane over the SAME law bytes the
kernel objects build): the containment law (the nested window
never escapes the outer one for every ordered clock triple — the
monotone clock's promise plus the callee's program order as the
premise, the arithmetic as the assertion), the mass law (the
paired sw mass never exceeds the raw mass, the subtraction
exact under the containment), and the guard totality law (the
corrected pair answers None on the absence and anomaly classes,
Some only as the exact removal, for every state — the quotient
pinned by its defining multiply-and-compare property, the
divider circuit dissolved, the Z12 lemma-decomposition lesson
applied one more tier down). The calibration: the three claims
flipped and REFUTED with concrete kani counterexamples
(2026-12-14, kani 0.68.0 / CBMC 6.11.0). The sampler ledger's
census moved 6 to 9 — the Z24 sibling split rides the 600-line
law's pure move, one family, two files, one ledger
([verifier-sampler-gate.py](../scripts/supermassive/verifier-sampler-gate.py)
counts both).

**The battery's anti-gimmick row.** On the histogram legs' real
bulk traffic (the volume law's deterministic point — thousands
of selfcost samples per direction), at least one sampled half
MUST carry a valid self-weight pair: the sw count pairing with
the raw count, `sum(sw buckets) == samples`, the sw mean inside
the sw bounds, the corrected pair born exactly, and
`corrected_mean <= mean_ns` — the corrected figure errs HIGH,
never low. A pre-v37 binary or a pairing break is the row's own
catch; the honest absence rides null and never passes as a
measurement.

**Why never-done**: no limiter in this class corrects its own
observer effect — the cost a tool publishes is usually the tool's
own weight dressed as the work's; here the tool prices its own
bias, the correction's arithmetic is proven for all states, and
the battery refuses the flattered figure on every push. The
full record lives in
[docs/research/NIGHT_Z24_SELF_WEIGHT_CORRECTION_LAWS.md](research/NIGHT_Z24_SELF_WEIGHT_CORRECTION_LAWS.md).

## night-frontier-Z25 — the engine theorem (D25): the aggregate bound, machine-checked

The estate's own headline — the oQs-ZADC engine definition's
"the aggregate stays exactly `rate × t + burst + 64 KiB` under
every adversarial shape" — was, before this rung, a CHAIN of
per-piece theorems: D17 interleaved the budget core (the
conservation ledger P1, the debt cap P2 — every schedule, no
time), Z12 proved the refill and enforce totality (every hostile
state, no schedule), and the COMPOSITION — conservation + window
ownership + credit mass + debt pairing + cap ⇒ the delivered
bound — lived in prose (ecn.rs's invariant chain, the budget law
in PERFORMANCE.md). This rung turns the composition itself into
verifier verdicts: not a new law, the WHOLE law, the capstone the
estate's proof layer was built to carry.

**The shape, three tiers plus the census (every boundary stated):**

- **Tier 0 — the per-call pairing (the kernel's own bytes).**
  `debt_pay_never_forgives_more_than_it_pays_for_all_inputs`:
  for EVERY stock and debt word, one debt_pay call never forgives
  more debt than the tokens it deducts and never mints on either
  side — the call-site law's arithmetic half (the load-bearing
  wall ecn.rs's own doc names), proven over the includeable
  kernel function itself.
- **Tier A — the engine order account (the interleaved tier).**
  Five new proof-side shadows on the SAME World the Z17 theorems
  drive (`interleave_model.rs`: the world clock `t`, the window
  chain anchor `pool_stamp0`, `owned_ns`, `windows`, `marked`,
  `forgiven`, `unpaired`, `products`) and their laws — the clock
  band (the stamp never passes the clock), the window chain
  (every owned nanosecond claimed once inside the stamp chain,
  the disjoint ownership the CAS buys), the exact debt ledger
  (the word IS the marked minus the forgiven), and the
  forgiveness pairing (the split tier's named unpaired residue
  pricing the pairing a single segment cannot see — Tier 0 pins
  it at zero for the kernel's program order). Three preservation
  harnesses, one per segment family (refill, verdict, plumbing —
  the induction's completeness demands every segment carry the
  account): for EVERY (Z17-law + order-law) state, every segment
  preserves the order — and by the Z17 induction ("a violation is
  a first order-law-failing segment") every interleaving of every
  length preserves it. The ktime premise (`now >= t`) kills the
  absurd-excursion heal from every account state — the solver
  itself proves the heal's backward move a dead branch.
- **Tier C — the composition (the Z12-decomposed linear form).**
  Four harnesses of seven-or-fewer free shadows each (the
  monolithic eleven-variable shape ground past the ceiling, the
  census record in the harness file's header): the debt column
  (marked <= cap + paid + unpaired), the stock column (spent +
  paid <= burst + q + windows, over the byte-form mass premise),
  the assembly (the paid term CANCELS — the conservative bound:
  delivered <= burst + products/NS + windows + unpaired +
  65,536, every interleaved schedule), and the TIGHT row —
  burst + products/NS + 65,536 + 1 (the +1 the genesis
  remainder's ceiling; ZERO at the apply path's zero-bucket
  genesis): the documented headline bound, machine-checked in
  its byte form, the products quotient pinned by its DEFINING
  property (the Z24 multiply-and-compare discipline — q × NS <=
  products, never a division circuit).

**The census, honest (the retired shapes and their carriers):**
the per-window mass identity (one refill_credits call's whole
credit plus its new fraction never exceeds its true
rate-times-elapsed product plus the fraction it carried) was
measured in three kani shapes — every one grinding past the
ceilings at 36k-40k variables, the division-inversion circuit
class the Z12 census itself named; the credit segment's
full-account preservation ground at 63k; the assembled per-packet
driver at 77k. All stand RETIRED BY CENSUS with their records
(kani_engine.rs's header and Tier D section, the ledger's census
block) and ride the SAMPLED tier instead — `engine_laws.rs`, four
families at 4096 shrinkable cases each: the mass identity over
the kernel bytes, the split-product equality (the account
anchor's exactness), the nonnegative multiplication's
monotonicity (the dt conversion's own arithmetic), and the DRIVER
FAMILY — random packet sequences through the verdict path's own
program order, the FULL account (order, mass, and the fresh-read
bank) asserted after every packet, the composed conservative and
tight bounds at the end. The reopen levers, named: a solver
generation that common-subexpresses the split-multiply against
the division's own product, a domain-sliced decomposition, a
per-packet lemma decomposition — the same doors the retired
forward-clock refill fidelity holds.

**The calibration (the ledger's own law):** three negative
controls refuted with concrete kani counterexamples (2026-12-16,
kani 0.68.0 / CBMC 6.11.0) — the pairing inverted (a debt_pay
that over-forgives), the tight bound with the 64 KiB cap term
DROPPED (the cap is load-bearing: a CE-reactive sender's marked
deliveries are real bytes), and the window chain inverted at the
refill family. The committed tree carries only the green theorem
harnesses; the ledger (verifier-engine-ledger.json) holds the
controls' record, the census, and the boundary.

**The lockstep gate (the dropped-row-is-a-dropped-theorem law):**
`verifier-engine-gate.py` asserts the committed
verifier-engine-ledger.json against the tree — every ledger row
names a harness that exists in kani_engine.rs, every harness
carries a row (a new witness is a review event), every harness
rides the proofs workflow (a theorem not run is a theorem not
held), and the sampled tier's four carried families exist by
name in engine_laws.rs. The gate rides the verifier battery
beside the Z20/Z23 gates (supermassive-init.sh), rootless.

**The live witness (the battery's own anti-gimmick row):**
`stage_server_engine_bound` (supermassive-test.py's server
phase) drives the theorem's own adversarial shape — an ECT(0)
UDP hammer blasting an over-budget cgroup at line rate, the
CE-ignoring class the debt law exists to bound — and asserts the
kernel ledger's OWN allowed column stayed inside
rate × span + burst + 64 KiB for the MEASURED span, with the CE
ledger naming the lane's engagement (ce_marked_bytes > 0 — a
bound row that never marked would be vacuous for the debt
composition, the exact gimmick this battery refuses).

**Why never-done**: no per-app bandwidth limiter in this class
carries its shaping guarantee as a machine-checked composed
theorem — conservation and window ownership proven for every
interleaved schedule, the debt pairing proven over the kernel's
own bytes for every call, the assembly proven in exact integer
arithmetic, the sampled tier carrying the arithmetic identities
the census retired with full records, and the live battery
witnessing the composed bound on real traffic against the
adversary it was built for. The bound stops being a claim the
docs make and becomes a fact the CI refuses to let drift. The
full record lives in
[docs/research/NIGHT_Z25_ENGINE_THEOREM.md](research/NIGHT_Z25_ENGINE_THEOREM.md).

## night-frontier-Z26 — the clamp conservation theorem (D26): the wire-volume bound, machine-checked

The quota saver's Layer 1 claim — the README's words since
schema v25: "cooperative TCP senders hold their in-flight bytes
down BEFORE the bytes cross the link" — was, before this rung,
the lane's live evidence (the recwn-probe rows, the A/B
harness's wire verdict) plus the law's own exact-value pins
(test/ebpf/limiter/recwn_tests.rs's twin discipline). The
claim's own SHAPE — for EVERY cooperative sender schedule, the
wire never carries more than the acknowledged stream plus one
clamped window, one window per round-trip — lived in prose. This
rung turns the composition into solver verdicts, the Z25 shape
one lane over: not a new law, the WHOLE lane, the ingress twin
of D25's egress aggregate bound.

**The shape, three tiers plus the census (every boundary
stated):**

- **Tier 0 — the clamp's own arithmetic (the kernel's own
  bytes).** Two theorems over the includeable law itself
  (`#[path]` to ebpf/src/recwn.rs, the same bytes the kernel
  object builds and recwn_flow.rs derives the advertised
  window from): the target window's TOTALITY and band
  membership for every hostile (u64 rate, u32 rtt) — kani's
  own overflow discipline proving the law's PLAIN u64 multiply
  (the BPF ISA's no-widening-multiply constraint that forbids
  the checked form) overflow-impossible for every input, the
  sanitize cap's prose claim upgraded to a verdict — and the
  BDP ceiling in product form (window x 1e6 <= rate x rtt +
  the band floor x 1e6, in u128 exact arithmetic, the
  multiply-and-compare discipline, never a division circuit):
  the clamp's window is one pipe's worth of bytes, never more
  than the floor's margin above it.
- **Tier A — the conservation account (the interleaved
  tier).** The cooperative-sender model (proofs/src/
  clamp_model.rs, the Z17 segment shape): P1 the
  byte-conservation ledger (sent == acked + in_flight, bytes
  never mint, never vanish), P2 the in-flight bound (the
  RFC 9293 sender-side obligation, abstracted to byte
  arithmetic), and the three segment families — the
  cooperative send's admit guard, the drain's
  outstanding-only guard, the retransmit/idle plumbing (the
  retransmit booked into its OWN named residue column,
  bounded by no window law — the lossy-link physics the ECN
  lane owns, carried so no harness can conflate the two
  volume classes). Three single-step preservation harnesses:
  for EVERY (P1 + P2) state, every segment preserves the
  account, and by the Z17 induction ("a violation is a first
  law-failing segment") every cooperative interleaving of
  every length preserves it — the wire never carries more
  than the acknowledged stream plus one clamped window.
- **Tier C — the window-integral composition (the sibling
  file, the 600-line cap's pure move).** The one-round
  recurrence (sent-now <= sent-lag + window, from P1 + P2 +
  the STATED round-trip lag premise — the world's propagation
  promise, assumed never proven, the ktime-premise
  precedent), and the three-round chained witness (the
  telescoping accumulation sent_3 <= sent_0 + 3 x window,
  machine-checked at depth three — deeper chains ride the
  same induction plus the sampled driver). The in-band quota
  conversion — the ingress twin of D25's headline
  (sent-delta x 1e6 <= rate x span + window x 1e6: the wire
  volume over any span is the policy's own byte budget for
  that span plus ONE window of convergence slack) — is
  retired by census below, carried by the sampled driver.

**The census, honest (the retired shapes and their
carriers):** the two-call comparison family — the retune's
extend-never-shrink law, the sub-floor byte-exactness
contract, the srtt monotonicity — every shape measured
grinding past the local ceilings at ~14.7k variables (two
independent const-division circuits; CBMC common-subexpresses
even IDENTICAL calls not), the same division-inversion class
the Z12 census named; and the in-band quota conversion's
assembled form — 201,254 variables / 1,131,601 clauses,
undecided past 400 seconds, five u128 multiplies including the
95-bit rate-times-span product, every decomposition route
passing through the multiply-monotonicity class the Z12
census retired. All stand RETIRED BY CENSUS with their
records (kani_clamp.rs's header, kani_clamp_compose.rs's
retirement record, the ledger's census block) and ride the
SAMPLED tier instead — clamp_laws.rs, four families at 4096
shrinkable cases each: the reference equality (the kernel
bytes against an independent widened twin), the order laws
(the census's carrier for the two-call family), the band
boundary vectors (the law's own edges at exact values), and
the COOPERATIVE DRIVER — random sender schedules through the
model's own segments, the round-trip lag discipline enforced
BY CONSTRUCTION (an acknowledgment pops only pending sends
one full round old — the Tier C lag premise made mechanical,
never assumed), the FULL account asserted after every event,
the general row (one window per round-trip) and the in-band
quota row asserted at the end. The reopen levers, named: a
solver generation that common-subexpresses the duplicated law
call or the chained multiplies, or a
multiply-monotonicity comparator lemma the solver accepts as
a rewrite.

**The calibration (the ledger's own law):** three negative
controls refuted with concrete kani counterexamples
(2026-12-16, kani 0.68.0 / CBMC 6.11.0) — the cooperative
send guard relaxed by ONE byte (a sender a single byte past
the window breaks P2, refuted in 0.099s), the drain's
outstanding guard dropped (an acknowledgment minting bytes
the ledger cannot cover breaks P1, refuted in 0.068s), and
the one-round recurrence with the lag premise dropped (a
sender running more than one window ahead in the sub-round
world the premise excludes, refuted in 0.043s). The committed
tree carries only the green theorem harnesses; the ledger
(verifier-clamp-ledger.json) holds the controls' record, the
census, and the boundary.

**The lockstep gate (the dropped-row-is-a-dropped-theorem
law):** `verifier-clamp-gate.py` asserts the committed
verifier-clamp-ledger.json against the tree — every ledger
row names a harness that exists in kani_clamp.rs or its Tier C
sibling, every harness carries a row (a new witness is a
review event), every harness rides the proofs workflow (a
theorem not run is a theorem not held), and the sampled
tier's four carried families exist by name in clamp_laws.rs.
The gate rides the verifier battery beside the Z20/Z23/Z25
gates (supermassive-init.sh), rootless.

**The live witness (the battery's own anti-gimmick row):**
`stage_server_clamp_conservation` (supermassive-test.py's
server phase, after the engine row) drives the lane's own
subject — a fresh socket actively connecting from INSIDE a
policed 500kb cgroup — and reads the clamp back from the
kernel's own surface: the socket's SO_RCVBUF equals the law's
window through the kernel's documented doubling (500kb x
200 ms = 100,000 B, doubled to 200,000, the expectation
computed from the machine's own sysctls, never assumed); an
UNPOLICED control socket connecting to the same server reads
the OS default, not the clamp (the lane's cgroup scoping
proven live — the every-socket bug class recwn.rs's own
header warns about); and the conservation row asserts the
window-integral's arithmetic on the leg's own measured
numbers (received <= window x (rounds + 1), the span and the
connect round measured, never assumed).

**Why never-done**: no receive-window clamp in this class
carries its quota-saving claim as a machine-checked composed
theorem — the clamp's arithmetic proven over the kernel's own
bytes for every input, the conservation account proven for
every cooperative schedule by induction, the window-integral
composed in exact integer arithmetic, the census's retired
shapes carried with full records by the sampled tier, and the
live battery witnessing the clamp land with the law's exact
bytes on a real policed socket beside an unpoliced control.
The convergence claim stops being prose the README makes and
becomes a fact the CI refuses to let drift. The full record
lives in
[docs/research/NIGHT_Z26_CLAMP_CONSERVATION.md](research/NIGHT_Z26_CLAMP_CONSERVATION.md).

## night-frontier-Z27 — the harness-sensitivity census (D27): the battery's own teeth, counted

Every trust claim above this line rests on an instrument — the
pin battery, the ledger gates, the kani theorems, the live
probes — and until this rung, no instrument in the tree could
answer the one question that decides whether any of them is
worth its CI minutes: CAN it go red? The vacuous harness —
always green because nothing ever checked — is the failure class
the mutation-testing literature exists for, and no eBPF project
in the wild ships a census of its own verification battery.
D24 made the instrument price its own weight; this rung raises
the discipline one tier: the instruments prove their own teeth.

**The shape (one engine, two tiers, eight seeded faults):**
`scripts/supermassive/harness-sensitivity-census.py` seeds one
controlled fault at a time into a REAL law file and REQUIRES the
owning instrument to go red — a clz bucket boundary shifted one
bit in the kernel's histogram ladder (killed by the
`size_bucket_is_ilog2` pin), an off-by-one at the quantile
read's pinned edge (killed by the boundary pin), the footer's
dl|ul peak pair swapped (killed by the measured-span pin), the
sanitizer's Trojan-Source guard arm narrowed so an RLO walks
past (killed by the bidi pin) — the tier battery, the engine
law files themselves, run under the musl lane's own cargo shape
— plus four faults in the proof layer's committed records: a
clamp ledger row renamed behind the tree's back, one of the
six verdict layers dropped from the theorem census, a pinned
BPF_ATOMIC population drifted by one site, a pinned b2b
call-site count drifted by one site — the tier ledgers, each
killed by its own verifier gate with the gate's own red line
printed in the record.

**The laws (fail-closed, each proven by the firmware matrix):**
baseline-first (every instrument runs clean before any fault
and must answer green — a red baseline skips its mutants
because kills against a red battery prove nothing);
anchor-uniqueness (every mutant's byte anchor must match its
target exactly once — a drifted tree aborts loudly, the census
never guesses); byte-identical restoration (originals held in
memory, restored per mutant, re-proven by sha256 against the
startup snapshot); kill-with-evidence (the killer's own first
red line rides the record — the gate's FAIL text, the pin's
panic, never a bare exit code); the wedge-guard timeout (one
tier over: a wedged instrument is a red TIMEOUT row, never a
silent hang); and kill attribution (a red exit code is a KILL
only when the instrument went red — a mutant that breaks the
build never reached its instrument, so the census classifies it
UNVIABLE with the compiler's own line in the record, counts it
as an error, never as a kill, and goes red; without this law a
non-compiling catalog could print a full count no instrument
earned, the exact gimmick the census exists to refuse). The
SURVIVOR verdict is the census's reason to
exist: a fault the battery still passes fails the lane by name —
the census cannot be green while the estate is vacuous.

**The wiring (the night-fly-1 law, per-push):** the live census
runs as supermassive.yml's `sensitivity-census` job — rootless,
the ci.yml musl lane's own toolchain recipe plus pyelftools,
cap 15, the musl cache restored via restore-keys so the battery
tier builds on the musl lane's warm target dir; the engine's
own laws self-test beside the v1..v4 rows in ci.yml's check
job; and the job rides `oQs Guard - Supermassive` on every
`night-*` slot branch, so the ship lane's floor check waits for
the census like every other lane — a toothless battery can
never quietly merge again.

**The record:** `CENSUS (ledgers+battery): the battery catches
8 of 8 seeded faults` — printed per push with every kill's own
red line and the restoration proof. The ledger tier's 4/4 was
proven in-seat on landing day (2026-12-16): four instruments
green at baseline, four real mutations into the committed
records, four deterministic kills, every file restored
byte-identical. The battery tier's kills are the supermassive
lane's own green runs — and the tier earned them honestly: the
census's first full-tier outing returned 7 of 8 with R2's
boundary pin named as a SURVIVOR (its data never produced the
equality edge the >= exists for), the lane red by name, the
follow-up re-armed the tooth. The survivor verdict works on the
census's own battery. The catalog is pinned exactly like a
kani ledger — a mutant added or retired is a review event that
ships with the docs in the same commit, and the census doc
([docs/research/NIGHT_Z27_HARNESS_SENSITIVITY_CENSUS.md](research/NIGHT_Z27_HARNESS_SENSITIVITY_CENSUS.md)) carries
the full table, the growth law, and the honest boundary with
its reopen levers (the kani solver tier covered by the ledger
gates today, the in-harness mutant tier priced and named as the
open lane).

**Why never-done:** the instrument that verifies the instruments
guards no feature and closes no bug — it is meta no shipping
project wants to pay for. The estate pays it because its whole
IP line is proof depth, and "our verification is itself
verified" is the only sentence that makes every other sentence
in this file worth a buyer's diligence time.

## night-frontier-Z28 — the dual-builder bit-identity witness (D28): the kernel bytes as a function of the tree and the pins alone

Every byte-level trust claim in the estate rode the
single-builder class. D4's reproducible lane proves the flagship
binary rebuilds byte-identically — but its two legs are two fresh
VMs of the SAME runner image: one builder, run twice. The
prebuilt eBPF lane — the kernel-resident bytes, the
highest-stakes artifact the estate ships — was written by one
writer through one pipeline, and its parity gates re-read the
committed objects against the committed manifest: a closed loop in
which a compromised or drifted builder produces
internally-consistent bytes nothing in the tree can contradict.
The "modified build with no trace" class, one tier up — not a
modified binary, a modified BUILDER. This rung closes the hole,
and the landing found the hole was deeper than the rung knew: the
shipped objects' DWARF still carried the writer's desktop
comp_dir (`DW_AT_comp_dir` = /home/rezky/Desktop/... for the
crate, the aya registry roots, the build-std core and
compiler-builtins — four leak classes, all absolute paths of ONE
machine), so the dual-builder claim was not merely unproven, it
was UNPROVABLE until the build was made path-independent.

**The law (the space axis):** `build/flags.rs` composes a
canonical remap trio onto every nested build of the validated
pipeline — `--remap-path-prefix=<actual root>=<canonical twin>`
for the three leak roots (the workspace ebpf dir, the cargo home,
the nightly rustc sysroot resolved live through rustup, never
guessed): `/zyntralium/ebpf`, `/zyntralium/cargo-home`,
`/zyntralium/rustc-sysroot`. The canonical twins are a fake root
namespace no real path collides with, mutually non-prefixing,
identical for every builder — the space axis of reproducibility
the way SOURCE_DATE_EPOCH (D4's lineage) is the time axis. The
trio rides BOTH rustflags routes now (the no-channel route that
used to fall through to the config file composes the full forced
set explicitly), and every direct builder that matters carries
the same trio (ci.yml's ebpf-host line composes it inline). The
flag CHANNEL is the lane's own, and the first CI outing caught
the lesson the hard way: the validated pipeline's nested build
inherits the ROOT crate's effective rustflags through the
build-script environment (the root config's codegen-units=1 rides
into the nested build), so no inline RUSTFLAGS composition can
ever equal the lane's bytes — the witness legs therefore ride THE
VALIDATED PIPELINE ITSELF, the one-writer invocation at the repo
root with no env rustflags, making the lane and the witness the
same construction (and the cross-environment half held either
way: the outing's inline composition still proved Ubuntu 26.04
and Debian trixie byte-identical before the tie went red). The refreshed lane
proved the change touched exactly the path-carrying debug data:
`.text`, every program section, every executable relocation is
byte-identical old-vs-new; the manifest's tree pin is unchanged
(same tree, canonical objects); the shape censuses still hold on
the refreshed bytes.

**The witness (the live proof, per push):** dualbuilder.yml's
three jobs — builder A on the estate's standard ubuntu-26.04
runner image, builder B in a debian:trixie container on a
separate runner VM (a different base distro, a different libc, a
different filesystem layout, no shared cache — a cache would be a
third opinion about what "the inputs" are) — each build the two
eBPF objects from the same commit through the same pinned inputs,
and the verdict job requires TWO things, fail-closed: the
cross-builder cmp (byte-identical objects from two environments
that never shared anything but the pins — the build is a pure
function of the tree and the pins) and the committed-lane tie
(the fresh bytes' blake3, by the lane's own pinned b3sum 1.8.7,
must equal the manifest pins — the shipped bytes are what any
builder produces, which kills the circularity of a parity gate
that only re-reads its own objects). The witness record — both
seats' provenance, every digest, the verdict — is archived per
run as the dualbuild-witness artifact: the per-release exhibit
the rung asked for, carried per push.

**The gate (rootless, pinned like a ledger):**
verifier-dualbuild-gate.py asserts the committed ledger against
the tree, fail-closed on six laws: the remap trio's home (the
ledger's canonical roots are exactly the constants build/flags.rs
defines), the lockstep law (both witness legs AND ci.yml's
ebpf-host line carry the trio), the witness's wiring (the
ledger's builder pair matches the workflow's actual jobs), the
witness's teeth (the cmp, the manifest blake3 tie, the archive
upload — named on both the ledger and the workflow side), the
twin-constant law (the ledger's digest pin equals
refresh-prebuilt.sh's B3SUM_VERSION), and the object set. The
firmware matrix (--self-test) proves the gate's own laws on a
synthetic tree: the clean fixture green, and six drift classes
each red by name. The gate rides the verifier battery beside the
Z18/Z20/Z23/Z25/Z26 gates, and the harness-sensitivity census's
L5 mutant (a canonical root renamed behind the tree's back) kills
it with its own red line — the Z27 growth law's first exercise:
the census's catalog grew from eight to nine in the same commit
as the instrument it guards, and `CENSUS (ledgers+battery): the
battery catches 9 of 9 seeded faults` from this rung on.

**The landing's own catches (the out-hunt):** the build-script
unit test tier was DEAD CODE — cargo test never compiles or runs
it (probe-proven on cargo 1.98.1), so the pins in build.rs and
build/flags.rs (the host-poison leak shapes, the damaged-artifact
self-heal, and now the remap laws) were honest code no lane ever
executed; ci.yml's check job now compiles build.rs with `rustc
--edition 2024 --test` and runs all of it, rootless, per push.
And ci.yml's ebpf-host smoke build was a third flag shape (its
inline RUSTFLAGS shadowed the config's full list, so its objects
carried no debuginfo and no BTF) — the line now carries the
lane's full set plus the remap trio: every builder in the tree is
one law.

**Why never-done:** the witness burns runner minutes proving
something no user-visible feature depends on, and the
path-independence prerequisite is invisible engineering nobody
asks for until the first supply-chain question lands. The estate
pays it because its IP line is proof depth, and "our kernel bytes
are a function of the tree and the pins alone — proven by two
independent builders per push, tied to the shipped lane" is the
sentence that turns the whole prebuilt trust story from an
article of faith into a machine-checked fact. The full record
lives in
[docs/research/NIGHT_Z28_DUAL_BUILDER_BIT_IDENTITY.md](research/NIGHT_Z28_DUAL_BUILDER_BIT_IDENTITY.md).

## night-frontier-Z29 — the twin-parity lane (D29): the shipped object's verdicts, proven equal to the userspace twin's, per event

The ask (the owner's approved research, 2026-12-17): the pure cores
(`math.rs`, `ecn.rs`, `rate_ring.rs`, ...) are `#[path]`-compiled
into BOTH trees — the bpfel object the kernel verifies and the
native test binary the laws pin — and nothing anywhere proved the
two compilations of the SAME source answer a verdict question
identically. Kani proves the twin's laws (D17/D25/D26), the
supermassive battery proves the OBJECT's bands (the engine legs,
the MMSPA delta), and the seam between them — same source,
different codegen — was trust. That seam is the D7 failure class
in miniature: silent, arriving without any code misbehaving, and
widest exactly when a toolchain pin bump or a kernel floor raise
recompiles one side of it.

**The instrument.** A standalone test target
(`test/parity_lane/`, `[[test]] parity_lane` — its own target on
purpose: the lane builds DORMANT, `--no-default-features`, no
aya, no nested eBPF nightly, so the supermassive stage job
compiles it for the musl VM rootfs beside the release payload
without paying the toolchain a second time) whose engine
`#[path]`-includes the SAME core files the object builds and
replays the GROUP-BUDGET verdict path call-for-call — the
`app::app` shared-bucket lane `enforce.rs` runs through plain
`math::enforce` (the bucket birth law, the token law, the ECN
debt pair, the ring booking, the stats booking; the legacy FCFS
shape the group lane documents). The supermassive verifier
battery (both kernel envelopes — the 6.6 LTS floor and the
resolved head) drives four live legs — ingress, egress, the ECT
rescue, the trickle floor — each a fresh cgroup pair and a fresh
apply, a loopback UDP schedule of hand-margined events, the wire
truth read from the receiver's arrival log and `IP_RECVTOS` cmsg,
and the twin invoked in-VM on the OBSERVED clocks. The verdict:
per event, exact, or the leg fails.

**The certainty contract (the physics the comparison rides).** A
loopback datagram's hook time is bounded by construction: egress
inside the sender's own `[pre-sendto, post-sendto]` clock pair,
ingress inside `[pre-sendto, recvmsg-return]` (a dropped datagram
books no recv clock — its hi end carries the measured latency
allowance, twice the widest observed arrival latency). The twin
evaluates every event at BOTH endpoints through CROSSED stamps —
the lo sim measures its refill credit from the previous event's
HI endpoint, the hi sim from its LO — the sound hull over every
admissible timeline (a same-endpoint pair would sit INSIDE the
true credit range and could certify a verdict the crossed
extremes refute). A verdict is CERTAIN only when both endpoints
agree; a straddling event is GRAY, excluded from the per-event
comparison, its post-event state widened to the sound hull (the
lowest post-branch stock to the highest pre-branch stock), and
counted against the ledger's gray budget. The schedules are built
with margins that dwarf the measured interval widths — rate-time
in the hundreds of bytes against intervals in the tens of
microseconds — and BOTH numbers are pinned per leg in the parity
ledger.

**The laws.** The per-event law (every CERTAIN event's kernel
truth — arrival, CE marking — equals the twin's verdict) and the
counter law (the status row's six ledger words inside the
certain-plus-gray hull, exact equality at gray zero) ARM AT
LANDING, census mode included — parity is the lane's whole point,
not a budgeted number. The ring law compares the status row's
rate-ring series against the twin's per-second delivered series
wherever the 8-slot window alignment is knowable (a coverage gap
makes positions unknowable and is skipped, never guessed). The
hygiene law (the idle member books zero) and the mixture law
(both verdict classes proven, the ECN leg must deliver a CE mark)
kill the vacuous pass. The gray, interval, and certain-event
budgets ride the ledger's armed flag — `MASS-PARITY-CENSUS` rows
while false, the Z9 census posture, no half-armed state — and the
gate's `--self-test` (eighteen rootless checks) proves the ledger
audit's negative probes and the comparator's red team (a flipped
verdict, a missing prediction, counter drift, a drifted ring
slot) before any kernel is involved. The census grows its TENTH
mutant (R10): a one-byte shift of the skb-overhead law — the
datagram-header constant the whole verdict arithmetic rides —
must turn the parity laws red.

**The physics notes the lane's first design had to earn (the live
runs taught three of them):** the hook books skb->len, the FULL
datagram (IPv4 20 + UDP 8 above the payload — loopback carries no
L2 header), and the wire's true payload cap is 65,507 bytes — the
IPv4 total-length field tops at 65,535, one byte UNDER the 65,536
loopback MTU, so the MTU-exact skb == burst birth event is
physically impossible on IPv4 and lives in the law vectors only;
an EGRESS drop propagates out of ip_output's
BPF_CGROUP_RUN_PROG run and lands in the sender's own sendto as
EPERM — the sender FEELS the drop, a physics fact this lane is the
first in the estate to book (the ul leg's sender treats EPERM as
the verdict outcome it is); the RECWN and pacing primes stamp
their socket hints on the policed path, but the sock_ops dispatch
is TCP-only by construction, so a UDP lane's sockets are never
clamped and the primes stay side effects without verdicts; UDP
itself is the determinism choice (no retransmission noise, no
congestion control second-guessing the schedule); and the
schedules' ring tails keep every second of each leg's span covered
so the 8-slot alignment stays knowable.

**The arming record:** the ledger landed in census posture
(armed:false, MASS-PARITY-CENSUS rows) and armed at supermassive
run 50114099355 — both kernel envelopes, all four legs, 81/81
events certain, gray 0, zero per-event or counter mismatches: dl
26/26, ul 26/26, ecn 19/19, boundary 10/10, with the interval
budgets pinned at the dropped-event allowance's construction
headroom (3 ms against the 2.05-2.10 ms watched; the ul leg's
send-clock pairs at 213 µs against a 400 µs budget). The landing's
own catches (the out-hunt): the counter law refused the first
run's vacuous pass (the receiver's socket was parent-created, and
sk_cgroup pins at creation — the policed path never engaged; the
join-before-create law the ecn-probe already wrote, violated by
the first draft and caught by the lane's own mixture of laws), and
the mixture law refused the boundary leg's all-allows run (the
birth event's resize left the trickle trail unbroken — the
schedule now carries its full hand-summed token trail in the
comment, twin-verified before landing).

**The honest limits, stated plainly.** The lane proves the
group-budget path — the arithmetic every other lane rides through
`refill_window`/`try_consume`, not the DRR/CAKE compositions
above it (their cascade is the lane's growth rung, named here so
the next maintainer knows where the ladder continues). The twin's
orchestration mirrors `enforce.rs`'s group-lane order by review —
the kernel's composition cannot be `#[path]`-shared — pinned by
the hand-summed law vectors and by the parity verdict itself (a
mirror that drifts from the object fails the lane, never passes
it). The depth histogram's sampled aggregates are out of scope by
physics: the 1-in-1024 per-CPU sampler is nondeterministic by
design, and parity over a sample set would be parity with noise.
And certainty is a measured-physics contract — margins dwarf the
pinned interval budgets, and the ledger holds both numbers per
leg, per envelope.

**Why never-done:** differential testing exists in the literature
(TCP stacks, parser fuzzers), but a CI-gated
kernel-object-versus-userspace-twin verdict lane — same source,
two codegens, per-event exactness on nanosecond interval bounds,
armed on both kernel envelopes — requires an estate whose cores
are pure enough to compile twice and whose honesty culture would
rather carry a gray column than fake a certainty. The prerequisite
IS the architecture; the lane is the proof the prerequisite was
worth building.

## night-frontier-Z30 — the certified nanosecond verdict: the fail-open theorem (D30), the static census and the first WCET refusal (D31 — reopened and closed at D35), the ISA third seat (D32)

The arc the Z22 mirror opened — the datapath that publishes its own
per-packet cost — left two questions unpinned and one axis unwitnessed.
The Z30 depth closes all three, in the direction the estate's own
law demands: not one new mechanism, one new surface — the EXISTING
instruments, made theorems, censuses, and witnesses.

**D30 — the fail-open observability-independence theorem.** The
estate's standing posture — every observability lane fails open (a
lost stats insert, a full map, a missed ring row, an unsampled
packet must never move a verdict) — lived as prose in the
datapath's own comments and as examples in the rootless pins. Three
tiers turn it into law over the same bytes the object builds. The
for-all tier (`proofs/src/kani_failopen.rs`, three theorems on the
one-harness matrix): the book lemma — for EVERY stats row and
packet, the plain booking moves exactly its class's two columns
and leaves every other word bit-identical; the debt lane's
cap-refusal — a charge lands only inside the 64 KiB cap and lands
exactly, a refusal leaves the word bit-identical, never a fourth
verdict class; and the rescue booking's exact seven-column law
over hostile pre-states. THE FULL stats-blind equivalence (the
Some-run's verdict and bucket identical to the None-run's, for
all inputs) was censused the Z12 way: the doubled enforce circuit
measured past the one-harness fifteen-minute ceiling on this
solver generation (two consecutive cancelled seats, the sibling
lemmas green around them), so the equivalence law rides the
SAMPLED tier — the proofs crate's `enforce_is_stats_blind`
property, 4096 shrinkable cases per push — with the reopen levers
named in the kani file's header (a per-seam lemma decomposition
or a wider seat). The rootless fault
battery (`test/ebpf/limiter/failopen_tests.rs`): the composed
verdict path (enforce, the debt pair, the ring wrap — the twin's
group-lane shape) driven with the lanes forced to their failure
postures, verdict-for-verdict against the healthy lane across
randomized adversarial streams and hand edges, with the rescue
fallback's lawful trajectory divergence stated and bounded
honestly — and the comparator's own teeth pinned: a coupled mock
(a verdict that consults its own bookkeeping) must be caught, or
the battery is decorative. The live tier
(`scripts/supermassive/verifier-failopen-test.py`, both kernel
envelopes): the pinned maps at CAPACITY — cgroup_limiter_stats and
both rate rings, filled with bpftool junk rows until the kernel
answers E2BIG (the saturation proven per run, never trusted from
the constant) — and two members: the saturated leg (apply with the
probe ON, the row books, a paced 3 s UDP window at 1mb — the band
holds AND the row keeps booking past its probe baseline:
enforcement and bookkeeping both alive under full maps) and the
absent leg (apply `--no-test` — the tool's own probe refuses to
read counter evidence a full map cannot write, the honest refusal —
the band holds with the booking DEAD, the status row PRESENT with
all four counters at zero, the unwrap_or(0) family's own honesty,
nothing fabricated in either direction). The family's lockstep
gate (`verifier-failopen-gate.py`, the Z20 shape) holds ledger,
tree, and every lane in both directions — a harness renamed, a
battery law dropped, a workflow row deleted, or an init.sh row
removed is a red row, never a silent pass. Why never-done: no
per-app limiter in the class carries a machine-checked
independence theorem between its enforcement and its bookkeeping —
the posture exists everywhere as intent, nowhere else as a for-all
theorem plus a fault battery plus a capacity-saturated kernel leg,
and the third tier (real maps, real E2BIG, the binary's own
surfaces) is the one no whitepaper can fake.

**D31 — the static instruction census and the first WCET refusal.** The
estate priced its verifier walk (Z9, verified_insns) and measured
its runtime cost (Z22/Z24, the mirror); nothing pinned what the
shipped bytes themselves carry. The census
(`scripts/supermassive/verifier-wcet-census.py`) is a raw ELF walk
over the two prebuilt objects — pyelftools for the sections and
relocations, a hand-rolled 8-byte BPF insn decoder (the frozen ISA,
no disassembler), the b2b call targets resolved through the
R_BPF_64_32 relocs (func symbols by st_value, section symbols by
the addend rule target=(imm+1)*8 — the rule the first walk
verified against the shipped bytes: call@778, imm 1146, .text
9176 = selfcost_tail). Pinned in
`scripts/supermassive/verifier-wcet-ledger.json` (the Z9 growth
law verbatim — any drift is a red row, a raise names its number
and reason): per program the exact static mass (enforce_dl 3094,
enforce_ul 3051, recwn 74, pace 52, the observers 58 each), the
exit and jump shapes (ONE merged exit per program — the verdict
register arrives by dataflow, never a folded constant; 53 backward
jumps dl, 48 ul — the syntactic count this depth read as bounded
init-retry loops beside the merged-epilogue gotos; the TRUE cycle
census is D35's below: one counted loop per enforcement program,
the rest of the backward jumps closing nothing), the helper census by id (81 helper sites
per enforcement program: the map family, the clock, the cgroup
and cookie attributions, the QUIC header reads, the CE setter,
the sk_storage prime), the b2b census by callee (15 sites:
hist_record, quic_flow_key, ring_verdict, ecn_rescue,
selfcost_tail, the compiler builtins), and the callee masses of
the .text family. The Z18 reconciliation: this census's atomic-DW
counts equal the committed atomic shape's populations (109/109
per enforcement section, 3 per observer) — two independent
instruments meeting at a number, neither able to drift while the
other holds. The decomposition (the D7 tie): the walk multiplier —
the verifier's own price over the static mass, 46.29x dl / 44.12x
ul against the head envelope's 143228/134599 pins — the one
number that names how much headroom a verified_insns raise really
leaves, recomputed beside the D7 ledger every run. The publication:
the `verdict_bound` block on both machine-scope JSON surfaces
(`status --print-json`, `ee <target> --depth --print-json`) — one
writer, two documents, numeric-only, always present (a property
of the binary, never of a session), additive at the tail, NO
schema bump (display-only, the endpoint-rate/self_cost additive
precedent; no map byte moves) — and the THREE-WAY LOCK: the object
the census walks, the ledger the battery gates, and the constants
the binary publishes (src/ebpf/render/verdict_bound.rs) all name
the same numbers, all asserted per push, the live publication row
checking the INSTALLED binary's own status document against the
object walk. **The WCET refusal, recorded as a finding — and its
correction.** The obvious prize — a certified per-path worst-case
instruction bound — was REFUSED at this depth on a miscount: the
53/48 backward jumps were read as bounded init-retry loops whose
bounds live in the VERIFIER's proof, not in the ELF, and the reopen
levers were named (a loop-free reshape of the object, or a kernel
lane exposing the verifier's proven loop bounds). The refusal was
machine-audited and published exactly as it stood, which is what
let the next depth check it: a backward jump is SYNTAX, not a
cycle — over the real edges only ONE backward jump per enforcement
program closes a cycle (the rest are merged-epilogue gotos), and
that one loop's bound sits in the ELF as the latch immediate.
night-frontier-Z32 (D35, its own section below) reopened and closed
the refusal on the same bytes, zero of them changed. What this
depth got right stands unchanged: the runtime envelope is the
mirror's measured distribution, never a static figure; the static
mass is what the census pins; and the verifier's walk count is a
state-exploration price (46x the static mass), never a per-path
cost. Why never-done: the "WCET for eBPF" stories the estate
read lean on that walk count as if it were a per-path cost, measure
runtimes, or hand-wave loop bounds (the prior-art reading rides the
D35 section); the estate instead pins what the bytes state exactly,
publishes it from the binary itself, and records every refusal —
and its correction — where the ledger's own history can be read.

**D32 — the ISA third seat, and the finding the witness measured.**
The dual-builder witness (Z28) proved the objects a function of the
tree and the pins alone across two seats of the SAME architecture;
the estate's own musl-arm64 job has built on aarch64 silicon every
push, and nothing tied THAT seat to the committed lane. The Z30
rider opened with the obvious shape — the whole-object
committed-lane tie on the arm seat — and the FIRST WITNESS RUN went
red with both digests named (limiter blake3 f863f615... vs the
pinned 656125e1...; observer 52833f65... vs 68224c77...). The
honest diagnosis followed in two steps: first the wrapper (the
DWARF/BTF provenance and the ELF layout the bpf-linker emits are
seat-dependent — a whole-file blake3 is a builder census, not an
ISA witness); then the kernel bytes themselves — the .text sections
extracted pure-stdlib from both seats at the release one-writer
invocation (sixteen lines over the ELF64 section header table;
binutils' objcopy does not know the BPF machine on every seat) and
they differ too (limiter .text 9e2e411c... vs the committed
3bc1fc30...): the BPF codegen is SEAT-dependent — the
aarch64-hosted and x86_64-hosted builds of the same pinned nightly
emit different instruction streams. An equality GATE would
therefore be a permanent lie, and the estate does not ship those:
the tie is REFUSED as a gate and kept as a CENSUS — ci.yml's own
micro-split job (the caps law's own answer for a lane that needs
its cold eBPF build) extracts and hashes the arm seat's kernel
bytes per push, deterministic for one tree and one seat (a drift
in the arm lane's own bytes is visible immediately), beside the
committed lane's, with the difference NAMED as the finding. The
reopen levers are named with it: the day the codegen is proven
seat-independent (an upstream determinism fix, or a
seat-independent build pipeline), the equality tie gates again.
The honest boundary stays the dual-builder witness's own:
hosted-arm-fleet silicon, and the supermassive kernel envelope
pair (6.6 LTS plus the resolved head) remains the x86_64 VM lane's
contract until an arm64 kernel lane is commissioned — named, not
hidden.

## night-frontier-Z31 — the autosize law (D33): the paced super-packet bound

The pacing lane (#15, schema v27) pins `SO_MAX_PACING_RATE` on a
policed cgroup's TCP sockets and the ledger stopped at "the stack
paces the stream at the policy's byte rate". Two kernel laws it had
never priced sit underneath that sentence, and together they
tighten the engine's own bound on the paced lane. No mechanism moved
to land this rung: the datapath bytes are untouched, no map, no
schema, no surface — the law was already in force on every kernel
the floor admits; it had simply never been read.

**Law one — the ceiling is hard.** The TCP stack recomputes its own
pacing rate on every ACK and clamps it by the ceiling the lane
pinned (`net/ipv4/tcp_input.c` `tcp_update_pacing_rate`, the v6.6
source: `WRITE_ONCE(sk->sk_pacing_rate, min_t(u64, rate,
sk->sk_max_pacing_rate))`). The automatic rate is the congestion
window over the smoothed RTT, inflated by the stack's own ratios
(200 % in slow start, 120 % in congestion avoidance — the
`tcp_pacing_ss_ratio` and `tcp_pacing_ca_ratio` sysctls); the lane's
ceiling cuts all of it. A paced socket never paces above its policy:
the Layer-3 claim "no over-budget burst" stands on a kernel store,
not on a hope.

**Law two — the same rate sizes the packet.** The super-packet the
write path builds (`tcp_tso_segs` over `tcp_tso_autosize`,
`net/ipv4/tcp_output.c`, the same arithmetic on the v6.6 floor and
on the head — the head adds a zero-MSS guard and an explicit byte
clamp in `tcp_tso_segs`, both twinned) aims at
`segments = max(bytes / mss, 2)` with
`bytes = min(sk_pacing_rate >> 10 + rtt_term, 64 KiB)`, where the
RTT term is `64 KiB >> (min_rtt_us >> 9)` while that shift stays
below 32 and nothing past it. The shift is the socket's default
pacing shift (`sk_pacing_shift` = 10: the budget is about one
millisecond of the socket's own rate), the log is
`tcp_tso_rtt_log` (9: the min RTT read in 512 µs units), the floor
is `tcp_min_tso_segs` (2), and the cap is the device's
`gso_max_size`. On law one's ceiling the pacing term is the POLICY's
own rate over 1024 — and on a path whose min RTT sits past the RTT
window (16.4 ms; the term is already below one byte from 8.2 ms) the
RTT term is absent. So the egress hook, which sees the super-packet
BEFORE segmentation, never sees from a paced socket a packet larger
than `headers + max(2 x MSS, rate / 1024)`.

**The consequence for the budget law.** The engine's aggregate bound
carries a `+ 64 KiB` slack — `ECN_DEBT_CAP`, the `GSO_ADMIT_FLOOR`
the drr core names, the largest super-packet the hook can be handed.
On the paced TCP lane that slack collapses: the per-admit quantum is
the autosize bound, not the floor. For every policy below 3 mb (bytes
per second — the parser's own unit, 1 mb = 1,000,000 bytes per second)
the two-segment floor binds (about 2.9 KB — twenty-two times tighter
than 64 KiB); the bound then tracks the rate up to the point where
one millisecond of policy reaches the ceiling (a 100 mb policy: the
collapse has nothing left to give and the bound IS the floor). The
lane's honest bound reads
`rate x t + burst + max(2 x MSS, rate / 1024) + headers`, the
D25/D26 family composed with a kernel law. The scope is exact: UDP,
QUIC and every non-TCP flow keep the 64 KiB floor (nothing sizes
their datagrams down); a congestion-control module that overrides
the segment goal (the head's `ca_ops->tso_segs` hook — BBR asks for
a larger floor) widens the floor for its own sockets; and the law is
a LONG-path law — a sub-512 µs path (loopback) reads the whole GSO
ceiling as its RTT term and still hands the hook 64 KiB
super-packets, which is why the CI loopback physics can never
witness the collapse and the live leg rides netem.

**The tiers.** The rootless twin
(`test/ebpf/limiter/autosize_tests.rs`, eight pins): the collapse
table across the policy rates the live leg drives (the parser's own
unit), the RTT term
priced step by step to its vanishing edge, loopback keeping the full
floor, the segment floor and the GSO cap for every rate and MSS the
lab can meet (the head's clamp included), monotonicity in the rate,
the byte bound covering every MSS from 1200 to 1460, and the
slack-tightening statement itself. The harness's own rootless half
(`scripts/supermassive/verifier-autosize-test.py --self-test`,
ci.yml): the same arithmetic with the collapse table CROSS-READ
from the Rust pins — the two instruments meet at one table and
cannot drift — plus the verdict logic's teeth on recorded shapes
(a sample one byte past the bound fails, a control under the paced
bounds fails, a wrong commanded pacing rate fails the premise). The
live tier (`supermassive-verify.yml` Phase 1.6, the runner-native
lane): a lab the harness owns — a network namespace on a veth pair
(MTU 1500) with 20 ms of netem on each side (RTT ~40 ms, far past
the window edge), a TCP sink inside the namespace, an uploader that
joins a fresh cgroup before its socket exists and pins cubic on it
(the floor's premise, stated where it is set) — and four legs:
`paced-1mb`, `paced-10mb` and `paced-40mb` assert the depth
histogram's exact `max` word (the egress hook's own record, read
while the member is alive) stays under the twin's bound at three
points of the collapse — the two-segment floor, the tracking band
and the top of the band — and that the lane's commanded
`pacing_rate_bytes` equals the policy's byte rate (the premise, read
back from `status --print-json`); `control-1tb` applies a ceiling the
lane clamps to the uapi field's `u32::MAX` so it cannot bind, and
requires the `max` word to sit PAST every paced bound — the
instrument's teeth, the row that keeps a dead histogram from passing
the paced legs alone. The sampler is one packet in 1024 per CPU, and
its share on a paced leg is thinner (the sampler observation
below), so each leg moves enough super-packets to land twenty-odd
samples and refuses to pass under two; an absent half prints the
kernel map's own view beside the finding; the measured `max` is a
lower bound of the true maximum, which is exactly what the one-sided
assertion `max <= bound` needs.

**The measurements, run by run.** Run 53114795714 (commit a2bb7673,
a 7.0.0-1021-aws runner): `paced-1mb` moved 24 MiB in 8,693
super-packets (`bytes_allowed` 25,617,868 — the mass plus 52 bytes of
header each) at `pacing_rate_bytes` 1,000,000 and its 12 egress samples
all read 2,948 bytes — two 1,448-byte segments plus the 52-byte
header, under the bound 3,020; `paced-10mb` moved 60 MiB in 7,293
super-packets (`bytes_allowed` 63,293,804) at 10,000,000 and its 26
egress samples all read 8,740 — six segments plus the header, under
the bound 9,865; `control-1tb` (`bytes_allowed` 335,884,668 in 6,545
super-packets) sampled 65,212 six times and 1,556 once — the 64 KiB
floor the collapse takes away, back the moment the ceiling cannot bind;
`paced-40mb` moved 400 MiB in 11,256 super-packets (`bytes_allowed`
420,015,720 at 40,000,000) and recorded NO egress sample for its leaf
while the same leaf's ingress half recorded 29. The sink counted
843,055,104 of 843,055,104 bytes sent. Run 53119175501 (commit
7cdca48c, another runner) moved the same masses with the same exact
byte accounting and answered a different sampler: the 1 mb leaf
landed one egress sample (2,948), the 10 mb leaf's egress half was
EMPTY, the control landed six (all 65,212) — and the 40 mb leaf
landed 18, every one 37,700 bytes — twenty-six segments plus the
header, under the bound 39,162, the twin's prediction at that rate to
the byte. Across every sample of both runs no packet ever crossed its
bound. Run 53126372215 (commit c49e096e, the first run beside the
scrambler on the larger masses) landed 22, 21 and 25 egress samples
at 1 mb, 10 mb and 40 mb — every one 2,948, 8,740 and 37,700 bytes —
and 9 for the control (65,212 six times, 1,556 three times), with
1,079,874 scrambler datagrams beside the legs and the sink counting
1,644,167,168 of 1,644,167,168 bytes sent.

**The sampler observation (open, named).** The shared per-CPU tick's
yield on a PACED leg is not steady: the 40 mb leaf went 0, 0, 0 and
then 18 samples across four runs, the 10 mb leaf 26 and then 0, the
1 mb leaf 12 and then 1, while the unpaced control held 7 and 6 and
the byte accounting of every leg stayed exact. A uniform sampler
misses eleven thousand packets with probability e^-11, so the
placement is not uniform on those legs: a paced stream is periodic
(the pacer's hrtimer) and the hook cycle it drives on one CPU — one
super-packet, its segments' ingress on the far socket, its ACKs back —
has a fixed shape, so a boundary every 2^10 ticks can alias against
that cycle and hold one packet's phase away from every boundary for a
whole run; which leg it strikes depends on the run's own phase. The
shape fits every figure above, but the mechanism is read from the
numbers, not instrumented in the kernel, and the ledger claims it as
the fit, not as the cause. What it means for the law: nothing — no
sample ever crossed a bound, and the gated legs read the collapse at
the floor and in the tracking band on their own samples. What it
means for the instrument: the one-in-1024 histogram is a sampling
instrument whose egress half can be starved for a paced socket that
moved thousands of super-packets, and a reader who sees an empty half
must not read "no traffic" into it (the status row's byte words are
the exhaustive instrument). The harness answers without touching the
datapath: the uploader and a jittered UDP stream on the harness's own
unpolicied leaf are pinned to one CPU, so every datagram lands its
ticks on the counter the paced packets are counted against and each
paced packet's phase against the boundary is random again — the
uniform share the sampler was designed for. The first run beside
the scrambler (run 53124011577, commit d602058c, 569,089 datagrams)
landed every leg — 6, 3, 6 and 4 egress samples at 1 mb, 10 mb, the
control and 40 mb, each sample the exact segment count the twin
predicts — at a share of 0.35-0.7 per thousand against the uniform
0.98, so the legs now move enough super-packets for that share to
land a dozen, and the next run (53126372215) answered 22, 21, 9
and 25 — all four legs again, every sample exact. The 40 mb leg,
an observation while its yield was unproven, is a gated leg again:
its yield read 18, 4 and 25 across the three runs since the uploader
was pinned and the scrambler sat beside it.

**Honest limits.** The bound is conditional on the path class — the
RTT term is decided per socket by its windowed minimum RTT, and a
fleet mixing short and long paths is served by the long-path bound
only for its long-path sockets. The `max` witness is sampled, never
exhaustive — and, per the sampler observation above, a sampled half
can also be EMPTY on a paced socket that moved thousands of packets
before the scrambler sat beside it. The live lane runs
on the runner's own kernel (the resolved head); the floor's
arithmetic is pinned by the twin from the v6.6 source, not
measured live. Every measured figure in this entry carries its run
and commit; no figure was written ahead of its measurement.

Why never-done: the autosize arithmetic is the stack's own, public
in the source tree since the 4.12 TSO autosize series (the RTT term
on every kernel the floor covers) and cited nowhere as a policer's
slack term — no per-app limiter in this class bounds the super-packet
its hook sees from the sockets it paces, and none composes that
bound with a machine-checked aggregate. The estate's own search
found no prior statement of the composition; that is a search
result, not a proof of absence.

## night-frontier-Z31 — the boot-clock span (D34, schema v38): one clock, the wall's promise kept across a sleep

The time-windowed policy (#13, schema v23) closed a gap and stated
its own residue in the same breath: the span was translated into the
kernel's monotonic clock so NTP slew and a manual `date -s` could
not move an expiry, and monotonic time does not count suspend — so
a span on a host that slept outlived its wall promise by exactly the
slept time. A bedtime span on a laptop that sleeps through the night
is the daily shape of that residue. This rung closes it with no new
mechanism: the object already read one clock once per packet; it
now reads the right one.

**The law.** The kernel keeps two clocks a userspace reader and an
eBPF program share: CLOCK_MONOTONIC (`bpf_ktime_get_ns`) and
CLOCK_BOOTTIME (`bpf_ktime_get_boot_ns`, Linux 5.8 — far below the
6.6 floor, met by construction), and the kernel defines the second
as the first plus the total time the host spent suspended. A span
is a promise about the wall, so the object's one clock is now the
boot clock — at every clock site: the verdict path's `now` (the
window gate, the watchdog, every lane's refill math), the depth
tail's stamp, and the mirror's three brackets — so no two words of
the map set can disagree about "now". Userspace reads the same
domain (`CLOCK_BOOTTIME`) at every site that writes or compares a
kernel stamp: the span translation, the wall bridge for the legacy
DAILY kind, the rate ring's windows, the watchdog line, the depth
tail's window. The budget theorems (D17, D25, D26) treat `now` as a
monotone non-decreasing word; the boot clock is exactly that, and
the proofs carry over untouched. The refill's one-second idle cap
bounds the post-resume credit exactly as it bounds any idle second
— a resume looks like a one-second idle to the bucket, never a
fountain.

**Why the bump is required, not polite.** The row layout is
byte-identical to v37 and the wall bridge keeps its map name — the
span words simply carry a different clock's nanoseconds, and they
are named for their domain now (`start_boot_ns` / `end_boot_ns`, the
userspace twin beside them). The version is the belt: a v37 object
under a v38 binary (or the reverse) would read the same bytes in two
clock domains, a silent lie of exactly the slept time, and the
schema gate refuses the mix. One forced reload (re-apply after
upgrade) re-translates every span and the bridge.

**The tiers.** The rootless pins
(`test/ebpf/limiter/bootclock_tests.rs`, four): a span keeping its
wall promise across a sleep — the kernel core and the userspace
classifier held to one verdict at the span's end while the
monotonic clock is still one hour awake into an eight-hour span
(the v23 verdict shown beside the v38 one, so the pin names what
moved); the exact edge in the boot domain; the wall bridge's round
trip; and the bridge surviving a sleep (the offset is invariant
across a suspend, where a monotonic-domain bridge would have read
the DAILY wall early by the slept time). The static tier: the D31
census of the shipped object carries helper id 125 at two sites per
enforcement program and no id 5 (the D19 ordering shape re-pinned
for the line shifts; every other census field answered the walk
unchanged). The live tier (`scripts/supermassive/verifier-bootclock-test.py`,
`supermassive-verify.yml` Phase 1.7): a control datagram blast
inside a 3-second span must be policed; the host is then asked to
sleep past the span and a second blast right after a REAL sleep
must answer the unlimited miss shape — the drop counter still —
while the monotonic clock sits inside the span and status reads the
window expired. By default the ask is made only on BARE METAL and only through an
RTC alarm (`rtcwake` into `freeze`, suspend-to-idle): a virtual
machine is not promised to resume from ANY suspend state, and two
hosted runners hung their jobs to the 15-minute timeout proving it —
run 53119518979 (commit 6b9c762d) listed `mem`, asked for it and
never came back; run 53121787923 (commit 98ebcfcb) asked for
`freeze` with an RTC alarm and never came back either. The harness
reads the host class from the kernel's own tables (the CPU's
`hypervisor` flag, then the DMI vendor strings) and asks a virtual
host for nothing; a human run that knows its host may name a state
(`--suspend-mode mem`, the laptop witness) or none. A host that is
virtual, offers no state this leg may ask for, has no RTC, or
sleeps under the span's remainder, SKIPS the post-sleep row with the
measured numbers: the leg is the standing instrument for every bare
metal host that sleeps (the owner's laptop is the first customer),
and the hosted runner's verdict is reported as what it is.

**Honest limits.** The live witness is decisive only where the host
really suspends; the hosted CI runners are not promised to. The
helper's contract — boot time includes suspend — is the kernel's
own (the UAPI helper list), cited, not re-derived. A suspended
host's sockets re-converge on their own (TCP's keepalive and the
pacing hrtimer are wall-domain too); the leg asserts the verdict
and the counters, never the transport's recovery time.

Why never-done: per-app limiters that carry a time-windowed policy
stamp it on the monotonic clock or on a userspace daemon's wall
timer; none reads the kernel's boot clock inside the datapath so a
kernel-enforced span survives a sleep with no resident process. The
estate's own search found no prior statement; that is a search
result, not a proof of absence.

## night-frontier-Z32 — the per-path instruction certificate (D35): the first WCET refusal reopened and closed on the shipped bytes

D31 refused the obvious prize — a certified per-path worst-case
instruction bound — with a named reopen lever: a loop-free reshape
of the object (53 / 48 back edges), the owner's approved lever.
Before reshaping one byte, the estate re-asked the question the
refusal rested on: ARE the backward jumps loops? The bytes answered
no, and the certificate landed with ZERO object bytes changed — the
D7 / D18 / D19 / D30 ledgers and the dual-builder pins untouched,
no prebuilt regeneration, no schema bump.

**The finding.** A backward jump is syntax, not a cycle. The census
builds each body's real CFG from the bytes the decoder already
walks — JA by its 16-bit offset, BOTH sides of every conditional
jump, the LD_IMM64 companion slot skipped, a bpf2bpf call's target
resolved through the relocation (the helper call has no edge) —
and runs Tarjan over those edges. Result: of the 53 backward jumps
in enforce_dl and the 48 in enforce_ul exactly ONE per program
closes a cycle. The rest are merged-epilogue gotos closing nothing.
The three compiler builtins that do carry cycles (bcmp, memcmp,
memmove) have ZERO call sites — dead LLVM emissions, named in the
census as unreached-cyclic and never silently ignored (the day a
program reaches one, the bound refuses by name). The one true
cycle is the MMSPA ancestor walk (`ebpf/src/mmspa_resolve.rs`,
`for level in 0..MMSPA_MAX_DEPTH`): the init `w6 = 0` at dl slot
790, the `ja` into the head at 791, the increment `w6 += 1` at 792,
the latch `if w6 != 32 goto 809` at 793, the head at 809 — one
`bpf_skb_ancestor_cgroup_id` call and one `cgroup_policy` map
lookup per level, the helper's 0 as the early exit — the ul twin the
same shape 25 slots earlier. The trip count the first refusal went
looking for in the verifier's proof sits in the ELF as the latch
immediate: 32, `MMSPA_MAX_DEPTH`.

**The three laws (each refuses by name).** One: the call graph is
acyclic — recursion is a cycle the inlining cannot unfold. Two:
every reached body is a DAG or the ONE counted for-loop whose trip
count the bytes state — a unique entry from outside; one
conditional latch jumping back to that head, its other side leaving
the cycle, its only in-edge the increment; a callee-saved counter
(r6-r9 — the helpers clobber r0-r5) with exactly one writer inside
the cycle, the increment by +-1; the init is the one immediate
move that reaches the entry with no other writer between it and
the head, and it dominates the entry (the register is free for the
rest of the body to reuse — r6 is written 121 times in enforce_dl,
the increment among them, and no other write sits between the init
and the head); the latch and increment a 32-bit pair, the init a
32-bit-range immediate, 0 <= init < bound < 2^31. Three: every
helper is PLAIN (an allowlist by id — a tail
call, a callback helper, or a loop helper voids the bound: it can
re-enter BPF code the inliner never priced). Anything else — a
second cycle, a latch against a register, an increment by two, a
bound below the init — refuses the whole program's bound: a number
the bytes do not state is invented, never estimated.

**The pricing.** The longest path in BPF instructions from the
entry to the exit: every callee inlined at its call site (a b2b
call is one instruction plus the callee's own longest run — every
exit of a callee returns to the same site), every helper call as
one instruction, LD_IMM64 as one. Evaluated in reverse
topological order (Kahn), never by recursion — a DAG may legally
point backward thousands of insns, the shape that fooled the first
refusal. The counted loop rides at its proven trips: the latch
gains (trips - 1) extra iterations, each the longest head-to-latch
run. The numbers, every one locked object <-> ledger <-> the
binary's constants:

| program      | static insns | true cycles | trips | path bound |
|--------------|-------------:|------------:|------:|-----------:|
| enforce_dl   |         3094 |           1 |    32 |       2520 |
| enforce_ul   |         3051 |           1 |    32 |       2496 |
| recwn        |           74 |           0 |     0 |         65 |
| pace         |           52 |           0 |     0 |         51 |
| observers    |           58 |           0 |     0 |         57 |

The bound is 81% of the static mass on each enforcement program as
a ratio (2520 / 3094, 2496 / 3051) — a length that counts the
loop's repeats, never a coverage claim, and nothing is claimed about
which arm a real packet takes. The ancestor walk is where the
repetition hides: its 31 extra iterations at 15 instructions are 465
of the dl bound, and a depth-6 socket pays 7 of the 31 (the walk's
own early exit).

**The tiers.** The recognizer's red team rides the census's
`--self-test` as a rootless ci.yml row (the D33 / D34 precedent —
no kernel, no binary, no ELF, nothing installed): the counted loop
priced at exactly 131 (two in, 32 trips of four, one out); five
broken loop shapes refused by name (an increment by two, no init on
the path, a load between the init and the entry, a latch against a
register, a bound below the init); the last-unobstructed-move rule
priced at 23 trips; the ISA refusals (an indirect ja, a target on
a companion slot, a target past the end); and the pricer against a
brute-force DFS over 25 random DAGs. The supermassive battery's
census row (`--assert`) and live publication row hold the ledger,
the object, and the INSTALLED binary's own status document to the
same numbers per push; the two exact-wire pins
(`test/ebpf/display_json_selfcost_tests.rs`,
`test/ebpf/render/depth_json_selfcost_tests.rs`) pin the three new
fields on both machine-scope surfaces — display-only, additive,
NO schema bump. The ledger's history carries the certificate as
its own entry: "the D31 WCET refusal reopened and closed on the
bytes as they ship".

**Honest limits.** Branch feasibility is not modeled: the bound is
the CFG's longest path, SOUND on every input and possibly loose (a
branch the bytes cannot take may still be counted; 81% is not a
tightness claim). The unit is the instruction by design — a helper
call is one instruction, its kernel-internal work unpriced (its COUNT
by class is priced since night-frontier-Z34, D37, on each class's own
longest path), so NO
nanosecond figure is derived from the bound; the runtime envelope
stays the mirror's measured distribution, and the verifier's walk
count (46x the static mass, 57x the bound) stays a
state-exploration price, never a per-path cost. The reshape lever
(one lookup attempt plus fail-open) would cut at most the 465 —
18% of the bound — and it changes the bytes, so it stays an owner
act for tightness, never a precondition of the certificate.

**Prior art, read honestly.** Sahu and Williams (eBPF '23) built a
BPF Runtime ESTIMATOR for production kernels — the program's static
structure combined with dynamic measurement of black-box helper
costs through `bpf_ktime_get_ns` — a hybrid that yields nanosecond
estimates a runtime policy can act on, measured per run rather than
proven: the runtime side of the question, an estimate, not a
per-path instruction bound read off the shipped ELF. µBPF (Kubica,
Imperial College, 2024) reaches a WCET through a bounded
interpreter it owns on microcontrollers — its verification doubles
as the WCET analysis so indefinitely-running code cannot load — a
runtime it controls, not the stock kernel's verifier over a shipped
stock-kernel ELF. The estate's own search found no work that reads a
per-path instruction bound off a stock-kernel-verified, shipped
ELF's own bytes, proves the loop's trip count from the latch
immediate, and publishes it from the binary itself; that is a
search result, not a proof of absence.

Why never-done: the certificate needed no new mechanism because the
kernel verifier already refuses what would void it (unbounded loops,
unknown jumps) — the shipped bytes are loop-bounded in the
verifier's own terms, and what the search found nobody doing is
reading that bound IN the bytes. The estate's own first refusal is
the exhibit: it counted syntax, published the count as loops, and
the miscount stood until a depth re-asked the bytes. The correction
is recorded where it happened — the ledger's history, the census's
own docstring, this section — never erased.

## night-frontier-Z33 — the certified-confidence mirror (D36): the statistical tier of the sampler theorem, distribution-free

Z23 proved the sampled set a published row folds IS the set the
gate sampled, and named the half it left open by verdict: what N
samples prove about the verdicts the gate never saw. The named
blocker was real — a concentration bound on the mean (Chernoff,
sub-Gaussian tails) needs a distribution assumption the tree refuses
to assume without field evidence. This rung takes the other route:
the ORDER-STATISTIC law needs no distribution at all. For a random
sample of n verdict costs and the population's q-quantile, the
sample maximum falls below it with probability exactly q^n (every
sample must land below it), so the maximum exceeds that quantile
with confidence at least 1 - alpha exactly when

    q^n <= alpha            (q and alpha rationals: the exact form)

and the whole certificate is an integer power comparison — no
logarithm, no float, no model of the cost distribution. The owner's
"lower-bound-on-samples-at-confidence half" lands as a table the
binary reads and the pins decide exactly. No datapath byte moved,
no schema bump: the certificate rides the self_cost block's
additive tail on both machine-scope surfaces (the endpoint-rate /
self_cost additive precedent).

**The ladder (the law file:
`src/ebpf/limiter/selfcost_tolerance.rs`).** Four rungs, each a
population quantile level and the EXACT least sample count that
certifies it at 95 percent (alpha = 1/20), decided in exact big
integers by the test tier (sufficient at n, insufficient at n - 1):

| level | least n | (level / unit)^n against 1/20 |
|------:|--------:|:------------------------------|
| 99.00% | 299 | `99^299 x 20 <= 100^299` |
| 99.50% | 598 | `199^598 x 20 <= 200^598` |
| 99.90% | 2995 | `999^2995 x 20 <= 1000^2995` |
| 99.99% | 29956 | `9999^29956 x 20 <= 10000^29956` |

A publication names the HIGHEST rung its sample count reaches; the
exact level for an arbitrary n sits between two rungs, so the rung
errs LOW on the level it claims, never high. The same rows agree
with the float estimate (the second route), the selection is exact
at every boundary and monotone across the domain, and the text
surface renders the level with no precision the unit does not carry
(99%, 99.5%, 99.9%, 99.99%).

**The bound.** The certificate states its figure on the last
nonempty bucket's CEILING (2^(b+1), a power of two): every sampled
cost sits strictly below it by the bucket ladder's own law (the Z23
ladder theorem), so the certified quantile sits below it too — the
figure the row's own buckets dominate, never an interpolated one.

**The premise, printed where the figure is.** The law holds when
the sampled set is a random sample of the verdict population — the
admission point must not depend on the verdict's cost. The gate Z23
pinned is SYSTEMATIC (a fixed position in every block of 2^SHIFT
ticks per CPU), and the alias law names what that costs: a stream
whose per-CPU period is p has p phases, and the gate can reach
exactly `p / gcd(p, 1024)` of them — ONE phase for every period
that divides the grid (fully aliased: every sample the same phase of
the stream), at most HALF the phases for every even period (the
alternating cheap/expensive stream is the shape to keep in mind:
every sample lands on the same parity), every phase when the period
is coprime with the grid. The research note that opened this rung
had the count as `1024 / gcd` — the residues the TICKS reach, not
the stream's phases — and the first pin run refuted it (period 1
and period 2048 both answered wrong); the corrected law is the one
the tree pins. The publication never states the figure without the
premise: the text clause reads `95% confidence: ≥99.9% of verdicts
< 2.0us (random-sample premise)`, the JSON block's docs say it, and
the field log carries the premise as a watch target
([FIELD_EVIDENCE.md](FIELD_EVIDENCE.md)) — a field entry recording a
traffic shape the systematic gate aliases is the graduation event.

**The tiers, each stated where it decides.** The exact powers ride
the TEST tier (`test/ebpf/limiter/selfcost_tolerance_tests.rs`, a
minimal base-2^32 big integer beside its pins): the solver cannot
carry a 150k-bit multiplier circuit, the Z12 lesson one tier up, and
the same pin set cross-checks every rung against the float estimate.
The for-all tier (`proofs/src/kani_tolerance.rs`, three harnesses on
the pinned kani 0.69.0 / CBMC 6.11.0, over the SAME law file the
binary builds by #[path] — the diff.rs precedent for a src/ law —
beside the kernel's own bucket ladder) carries the selection law
(the highest reached rung, monotone, exact at the edges; 323 checks)
and the bound law (the ceiling dominates every cost below the clamp
for all u64). The alias law's two for-all shapes RETIRED BY CENSUS,
the record in the sampler ledger: the enumerated form (a
symbolic-index array walk, undecided past 4m40s even over every
period up to 64) and the closed form against a Euclid loop (the
law's `%` on symbolic words is the division-inversion class the Z12
census named, undecided past 3m20s with the domain bounded to
sixteen bits) — the law rides the test tier's exact enumeration
(every period up to twice the grid, the divisors, the even periods,
the coprime shapes, the multiples of the grid, u64::MAX), and the
reopen levers are named (a divider-free statement of the phase
count, or a solver generation that decides the class). The
calibration, run before any verdict was believed (2027-01-02): three
negative controls REFUTED with concrete counterexamples — the
selection overshooting (0.87s), the first rung reached one sample
early (0.40s), the ceiling not dominating the cost (0.17s). The
sampler ledger's census moved 9 -> 12 (the gate's own schema), its
`open_lane` row now names what stays open: the premise by
CONSTRUCTION.

**The publication.** `self_cost.download.tolerance` /
`self_cost.upload.tolerance` on `status --print-json` and
`ee <target> --depth --print-json`, additive at the half's tail,
null below the first rung (the honest absence) and on the nested
self-weight half (the instrument's weight is not a verdict
population):

    {"confidence_bp":9500,"quantile_bp":9990,"samples_required":2995,"bound_ns":2048}

reads: with 95 percent confidence, at least 99.90 percent of the
verdict population cost less than 2048 ns. Both levels ride basis
points of one unit (10000), so a script never mixes percent and
permilles; `samples_required` is the rung's exact least count, so a
reader sees why the level stopped where it did. The nested rows'
existing keys never move.

**The battery's anti-gimmick row, and the mutant.** The supermassive
server phase's self_cost stage gained the Z33 row: on the real bulk
legs' sampled halves the published certificate must equal an
INDEPENDENT recomputation (Python's big integers re-deriving each
level's least n from the same exact power comparison, the bound
read off the published buckets), every sampled half must agree, and
at least one certificate must exist — thousands of samples beside a
null certificate is the JSON-shaped lie the row exists to catch. The
harness-sensitivity census gained its eleventh fault (R11): the
first rung shifted one sample below its exact least count must turn
the exact pin red — verified locally before the commit (the pin
fails with `298 samples do NOT certify`).

**The finding the rung filed against its own neighborhood.** The
bound law's clamp witness exposed a wording the existing publication
carries: `max_ns` is documented as "the last nonempty bucket's
upper ceiling minus one (the true largest is below it)", and that
is exact for every bucket but the last — the kernel ladder clamps
every cost at or past 2^31 ns into bucket 31, where it states no
ceiling (a cost of 2^32 ns sits in bucket 31 ABOVE the 2^32 - 1 the
wire would read). No measured verdict has ever approached 2.1
seconds, and the row is not a claim any session can reach; the
certificate this rung adds refuses that bucket outright (no bound is
stated for the clamped class — the publication's own refusal law),
and the `max_ns` wording is recorded here as the named residual for
the owner's call, not changed under this rung's commit.

**The de-alias lever, named.** The premise can hold by construction
instead of by measurement: a UNIFORMLY placed admission per block
of 2^SHIFT ticks (the block index's stateless hash picking the
position, the next admission point kept in the per-CPU scratch row —
one map-memory load on the unsampled arm, the sampled arm computing
the next point) makes the sampled set a random sample of every
stream, alias-free, and the alias law retires with it. It moves
datapath bytes and a map layout (a schema bump), so it is a lever
this ledger names, not a change this rung ships: the certificate is
honest today with its premise printed, and the lever lands the day a
field entry records a shape the systematic gate aliases.

**Honest limits.** The certificate is per direction, machine-scope,
pooled over the rows' whole life (the same population the mean and
the bounds describe); it bounds the RAW cost the buckets hold (the
corrected pair is a mean alone — the certificate errs HIGH with the
instrument's own weight inside it, the tool does not flatter
itself); the level is a rung, never the exact level (it errs LOW);
and the figure is bucket-bounded (a power-of-two ceiling, never the
true maximum).

**Why never-done**: no limiter in this class publishes a confidence
certificate on its own per-packet cost at all, and no measurement
tool of this shape states the sampling premise beside the figure
with a law that names the streams it fails — the industry shape is a
mean and a p99 with no sample count, no confidence, and no
admission law. Here the arithmetic is exact integers, the selection
and the bound are theorems, the retired shapes are recorded, the
battery recomputes the figure independently on real traffic, and a
seeded fault proves the pin has teeth. The search result, not a
proof of absence: a distribution-free tolerance bound on a
systematic self-sampler with its alias law named and its
de-alias lever priced is a shape this tree found nowhere else.

## night-frontier-Z34 — the per-path helper bound (D37): the expensive events of a verdict, certified by class

The D35 certificate bounds a verdict in INSTRUCTIONS and counts every
helper call as one of them — while a helper call is the one
instruction whose cost is a kernel function of its own (a map
lookup hashes and walks, a clock read samples the timekeeper, a
cgroup-id helper walks the socket's cgroup state). The certificate
named that limit honestly and derived no nanosecond from it. This
rung deepens the same certificate on the same bytes with zero object
bytes changed: the same longest-path pricer runs under a second
measure — a helper call of the priced class weighs one, every other
instruction weighs zero — and answers, per class, the MOST helpers of
that class any input can execute through the verdict path, every
callee inlined at its site, the counted loop at its proven trips.
The classes cover the whole plain-helper allowlist (a helper the
bytes newly invoke lands in a class or refuses the certificate), and
the unit stays the event: still no nanosecond is derived — the
runtime envelope stays the mirror's measured distribution.

**The numbers the shipped bytes state** (enforce_dl and enforce_ul
alike, the three-way lock holding object, ledger, and the binary's
own constants per push):

| class | at most, per verdict | what the number names |
|---|---:|---|
| `map_lookup` | 73 | the cold path: the 32-trip ancestor walk spends one policy lookup per level, the fresh-row lanes the rest |
| `map_update` | 12 | the get-or-create inits a first packet pays (NOEXIST inserts on the miss arms) |
| `map_delete` | 1 | the stale memo's drop |
| `packet_read` | 2 | the QUIC header reads |
| `socket_cookie` | 2 | the one fetch the lanes share, plus the tail's |
| `setsockopt` / `sock_ops_flags` | 0 | the enforcement hooks never set a socket option (the sock_ops programs do) |
| `cgroup_id` | 33 | the leaf's own id plus one ancestor helper per walk level |
| `ecn_set_ce` | 1 | the CE mark |
| `sk_storage` | 2 | the RECWN and pacing hints' prime reads |
| `clock` | 5 | ONE verdict clock (`now`), plus the observability arms' reads the sampled packet pays: the histogram tail's stamp, the mirror's t0, its nested probe's sw0, and its exit clock t1 — "the object's one clock" names the SOURCE, the bound counts the reads |

The recwn and pace programs bound at one map lookup, one setsockopt,
one sock_ops flags set, and one sk_storage read each; the observers
at four lookups, two updates, one cookie, one cgroup id.

The table is the Z34 landing's own record; since night-frontier-Z35
(D38) `map_lookup` is 74 (the per-CPU probe before the policy
lookup) and the ledger's history row carries the re-pin.

**Each class on its own longest path — the honesty the measure
owes.** The instruction bound's path and a class bound's path are not
the same path: a branch with more map lookups can be the shorter one
in instructions. So the pricer is run once per class over the same
CFG, and every class bound is SOUND on every input on its own; none
of them is a joint maximum with another (no single input is claimed
to attain all of them at once). The self-test pins exactly that with
a diamond whose helper arm is the shorter arm: the instruction bound
takes the other arm, the helper bound takes the helper's arm, a
class the body never calls prices at zero, a helper inside the
counted loop rides the proven trips (32 lookups for 32 trips), a
callee's helper counts at every inlined site, and the class census is
asserted to cover the whole allowlist (a helper outside every class
would price at zero on every path — a silent lie the assertion
refuses).

**What the numbers teach.** The certificate now states the cold path
in events: a memo miss on a deep socket costs up to 33 cgroup-id
helpers and 73 map lookups in ONE verdict — the price of the subtree
walk the memo exists to pay once — while the unlimited fast path
(a policy miss and a memo hit) is two lookups. The five clock reads
name the sampled arms' own tax: the unsampled packet pays one read,
the sampled packet five. None of this moved a byte; all of it was
always true of the shipped object, and nothing had ever stated it.

**The lockstep.** The ledger (`verifier-wcet-ledger.json`) pins the
`helper_bound` row on every program; the binary publishes the two
enforcement programs' figures as twenty-two constants beside the
path certificate's nine (`ENFORCE_DL_BOUND_MAP_LOOKUP` …
`ENFORCE_UL_BOUND_CLOCK`), and the census's publication check holds
the constants to the object walk; the live publication row compares
the installed binary's `verdict_bound.helper_bound` with the walk on
the real kernel; the `verdict_bound` block carries the new object at
each program's additive tail (existing keys never move) on both
machine-scope surfaces; the exact-wire pins hold the bytes on both
documents. No schema bump: display-only.

**Honest limits.** The bounds are the CFG's longest paths under each
measure — sound on every input and possibly loose where a branch the
bytes cannot take is still counted (the certificate's standing limit,
inherited). A class bound counts the helper CALLS, never their
kernel-internal cost, which varies with the map's occupancy and the
cache's state — the one figure no static walk can state, and the
reason the runtime envelope stays the mirror's. The feasibility
refinement (a symbolic walk pruning the branches the helper return
contracts make unreachable) is the deeper half, named and not built:
it changes the tightness of every bound here and needs its own
calibration before any number it produces is believed.

**Why never-done**: the eBPF WCET stories the Z32 section read stop
at instruction counts or runtime estimates; none states, per helper
class, the most expensive events a verified program can execute —
the figure a reader of a per-packet tax actually needs, since the
helpers are where the time goes. The certificate needed no new
mechanism: the CFG, the inliner, and the loop count were already
proven; one measure over the same walk answers a question the
instruction bound could not. The search result, not a proof of
absence.

## night-frontier-Z35 — the per-CPU negative cache (D38): the unlimited majority answers from a slot, the LRU memo becomes the second level

Both hooks sit at the cgroup root and see EVERY packet the machine
moves, while the policy maps hold the handful of cgroups zyntralium
was asked to police — so the unlimited majority is the datapath's
real workload, and it had paid one HASH lookup per packet forever:
the policy miss, plus (since MMSPA) the LRU memo hit that answers
"no root covers this leaf". NIGHT-perf-0 made the memo's invalidation
O(1) (the generation stamp) and Z6 proved the memo table for all
inputs; the remaining question was why a packet whose answer was
already resolved unlimited should pay any hash lookup at all.

**The design (schema v39).** A second memo level IN FRONT of the LRU:
two per-CPU array maps, `mmspa_pcpu_neg_dl` and `mmspa_pcpu_neg_ul`
(the memo's own direction law — a leaf may be unlimited in one
direction and policed in the other, so a negative belongs to the
direction whose walk produced it), each 512 single-word slots per
CPU, direct-mapped by the leaf's multiplicative hash (the
golden-ratio constant `0x9E3779B1`, the high nine bits of the u32
product — kernfs ids arrive in runs, the multiplier spreads them).
A slot carries ONE u64: `(generation << 32) | leaf`, the leaf a walk
(or a generation-current negative memo) resolved UNLIMITED under
that generation. The probe runs BEFORE the policy lookup: the
generation is read (the one Array read the resolver always took on
the memo path, moved ahead of the hash lookup and reused below), the
slot's word is compared against the pair's own packed word, and a
hit returns the unlimited verdict with ZERO hash lookups. Any other
word — another leaf's, a stale generation's stamp, the empty slot —
is a miss that falls through to the policy lookup and the memo
exactly as before. Nothing in the cache decides enforcement: it
short-circuits only a verdict the first level would have answered
the same way, and it fills only on an unlimited exit (the walk's own
negative, or the memo's Allow) — one aligned u64 store, never on a
policed answer.

**The laws** (ebpf/src/mmspa.rs, the pure core the kernel object
builds; `proofs/src/kani_pcpu.rs` at the for-all tier, four
harnesses on the proofs lane; the rootless twins in
`test/ebpf/limiter/mmspa_tests.rs`):

- THE PAIR LAW. For every slot word, leaf, and generation, the probe
  hits exactly when the slot is that pair's own nonempty word — a
  hit is never broader than the pair it was filled for. One pair a
  slot cannot carry, named: (leaf 0, generation 0) packs to the
  empty word itself (leaf 0 is the cgroup-id helper's failure value,
  generation 0 the never-yet-bumped word), so that pair misses
  forever — the safe direction, the memo path answers. The proofs
  lane's first run of the agreement harness found exactly that edge;
  the law now states it and the harness pins it.
- THE MEMO AGREEMENT. A slot fills from a walk's answer only when
  that answer is unlimited (root zero); filled, it hits for exactly
  the pair whose generation-current negative memo the first level
  answers Allow for, and for no other pair — the second level never
  answers where the first would not.
- THE SLOT LAW. Every leaf maps inside the array.
- THE STALENESS LAW. A word that hits under one generation never hits
  under another — the bump retires every slot on every CPU at once.

**Why it is sound — the memo's proof, inherited rather than
reinvented.** The ordering half is unchanged: the generation is read
BEFORE any policy read, and userspace bumps it AFTER every write of a
mutation lands, inside the mutation's flock. A slot stamped under G
is consulted only under G; the moment a policy lands the stamp is
G+1 and every slot on every CPU is dead by comparison — no sweep, no
cross-CPU atomic, no interrupt. The fallback sweep (the belt for a
failed bump) now zeroes every slot of both maps whole as well, so a
stale negative cannot outlive the memo sweep it is the twin of (the
sweep rides the per-CPU acquisition lane, the architecture pin's
ONE-path contract extended to the new map family). The single-word
slot IS the concurrency story: one aligned u64 store is single-copy
atomic on every ISA the floor covers (x86-64 and arm64 alike), so a
half-written slot cannot exist and the probe needs no ordering
primitive; per-CPU isolation makes the running CPU the slot's only
writer, and a direct-mapped collision costs a miss (the memo path),
never a wrong answer. The one window the memo always had is the one
the slot keeps: a program that read the old generation may answer
from a slot the concurrent mutation is about to kill — the single
in-flight packet of the write, bounded by preemption being disabled
across the program.

**The cost, stated plainly.** The unlimited packet on a hit pays the
cgroup-id helper (as always), the generation Array read, and one
per-CPU array index — two constant-time map reads, neither a hash
lookup, where it paid the policy hash lookup, the same Array read,
and the LRU hash lookup. The trade has a price and the price is
named: a packet policed AT ITS OWN LEAF (its cgroup carries the
policy) used to pay one lookup and now pays the Array read and the
probe before that same lookup — two constant-time reads added to the
minority path, the one under enforcement, where the flows are by
construction slow. A miss (a leaf's first packet on a CPU, a
collision, the first packet after any mutation) pays the probe on
top of the unchanged memo path. The per-packet gain on the unlimited
path is NOT measured: no instrument in the estate times a lookup
class, the battery's non-binding overhead row is noisy by its own
record, and no nanosecond is derived here — the claim is structural
(two constant-time reads instead of two hash lookups), the measured
envelope stays the mirror's.

**What the shipped bytes state** (the three-way lock holding object,
ledger, and the binary's own constants per push; the growth law's
history row names every number and its reason): the limiter object
grew 934,496 -> 949,248 bytes; enforce_dl 3094 -> 3117 static insns
and enforce_ul 3051 -> 3102; `path_bound` 2520 -> 2536 (dl) and
2496 -> 2519 (ul) — the probe sits on the worst path, the fill on
the unlimited exit; `helper_bound.map_lookup` 73 -> 74 on both
programs (the probe; every other class unchanged); `loop_bound` 32
and `cfg_cycles` 1 unchanged. The verifier's own walk widened with
the probe, measured on the real kernel (the supermassive verifier
budget, kernel 7.3.0): `verified_insns` 143,228 -> 144,622 on
enforce_dl (+1,394 states, +0.97 percent) and 134,599 -> 135,840 on
enforce_ul (+1,241, +0.92 percent) — the growth law's raise, named
in the budget ledger's history with the run and the reason: the
honest price of a lookup and a compare on every packet's path. Two
layout facts the re-pin recorded rather than papered over: the walk loop's latch is now emitted in its
De Morgan mirror spelling (`if R == 32` taken to the exit, the
fallthrough into the head) and the path certificate's recognizer
LEARNED the mirror — each spelling held to its own opcode and to the
side that must be the head, the self-test proving the same 32 trips
and refusing the two wrong spellings by name; and the compiler
tail-merged two of the three `ring_verdict` tail calls into one
shared site on each program (b2b sites 15 -> 14, the atomic
population unchanged at 109) — verified a layout fact, not a
semantic one: every lane still reaches a ring call, the exit paths
that bypass the ring keep their exact map/helper/atomic signature,
and the Z19 source RMW sites did not move. The layout is sensitive
to the source shape (an intermediate build of this same rung merged
a cmpxchg copy as well; the move that kept enforce.rs under the
600-line cap re-laid the bodies out again) — which is why every
figure here is read from the final bytes, never predicted.

**The lockstep.** The schema bump to v39 is REQUIRED (a pinned v38
object lacks the two maps; the forced reload re-pins the set, once,
re-apply after upgrade). The ledger (`verifier-wcet-ledger.json`)
carries the re-pin as a growth-law history row; the atomic and
subprogram shape pins moved with the dl layout; the published
constants (`ENFORCE_*` in `src/ebpf/render/verdict_bound.rs`) moved
under the census's publication check; the exact-wire pins on both
machine-scope documents moved with them. The proof tier gained four
harnesses on the proofs lane. The supermassive battery gained the
live witness a negative cache owes — a cache that never fills would
pass every enforcement row — `stage_server_pcpu_negative`: with no
policy anywhere, real unpoliced traffic from cgroup A fills A's slot
in BOTH direction maps exactly at A's own hash index (recomputed by
the battery from the cgroup id, the law's third twin) and in no
other slot, stamped with the live generation read from the pinned
Array; then a policy lands on A, the generation moves, A's download
is enforced by the kernel-side proof rows, and after policed traffic
in both directions no CPU's slot carries A under the live generation
— the stale word dead by law, the verdict from the lookup the cache
handed it to.

**Honest limits.** The unlimited path's gain is structural, not
timed (above). The slot count (512 per CPU per direction) is a fixed
shape: a host with more than a few hundred simultaneously active
unlimited leaves hashing across the slots sees collisions degrade to
the memo path — a miss, never an error; the count is not tuned to a
host because no host has shown a need. The fallback sweep's
post-sweep refill window (a program that read a pre-sweep memo and
fills after the zeroing) is the memo's own, inherited, and exists
only on the failed-bump path. The per-CPU map's memory is
`512 x 8 x possible_cpus` bytes per direction. The feasibility
refinement of the bounds stays the Z34 section's named, unbuilt half.

**Why never-done**: per-CPU caches in datapaths are usually counters
or bulk-state replicas invalidated by a broadcast; a NEGATIVE cache
whose every entry is killed by one 32-bit store, with no per-entry
invalidation state and no cross-CPU protocol, placed in front of an
LRU whose own proof it inherits whole, is a shape the eBPF literature
the Z30-Z34 sections read does not describe. The mechanism needed no
new helper, no new verifier capability, and no new CLI surface — two
array maps, one packed word, one comparison. The search result, not a
proof of absence.

## night-frontier-Z36 — The ISA law (D39)

The x86-64 verifier guest checks each enforcement program while the
budget battery holds its strict pins. The main function has 109
64-bit RMWs (23 locked adds, 77 locked compares and 9 locked fetch-adds).
The single memory exchange belongs to a callee. It counts once whether
the lock prefix is explicit or implicit. On Linux 6.6.142 and 6.12.117
the callee total was 23 versus 26 in the ELF. The three missing
compares were already absent from the translated image. The full
sequence of 132 translated RMW families matched machine code in
both directions on each kernel.

The transfer proof projects onto successful effects. Under coherence,
ordered effect pairs, stable map lifetimes and arithmetic headroom,
the token equation and debt cap survive arbitrary stale observations.
The checker covers 17 effects and 13 paths. A four-event belt example
admits an extra observation when two reads can move. Neither the
full SC trace nor the weak-memory generation guarantee follows.
The arm64 lowering remains a premise pending a native kernel lane.

herd7 7.58 then checked both belt cuts under three published models:
x86-TSO, ARMv8, and the herd project's LKMM-based BPF memory model.
The four-event witness is the weak models' own. The empty fast path
is a door only TSO keeps shut: with a dead credit chained before the
generation bump, the belt's plain stock read still returns the
initial zero on ARMv8 and in the BPF model, and the stamp certifies
the dead stockpile. D17's P4 transfers to x86-64 at its conservative
tier and fails at the stockpile bound on the weak seats. A returning
RMW in place of the plain read closes the door on every seat; that
one-line fix sits behind every pin and stays an owner decision. No
eBPF bytes changed. See the [proof and measurements](research/NIGHT_Z36_ISA_LAW.md).

## The Quota Saver — the Workload-Conditional Claim

The fourteenth, fifteenth, and sixteenth entries above (RECWN, ECN,
pacing) save quota by three different physics — the clamp holds what
the sender CAN send, the CE mark makes the sender back off, the
pacer spaces the departure — and the Layer 4 telemetry (schema v28)
books each lane's saving by the physics it actually owns. The
formulas are the empirical math the telemetry fills — one live
(the ECN one-for-one) and two retired with their graves pinned the
same way — every one held by rootless unit tests and read live by
the probes.

**The formulas.**

- `bytes_saved_by_recwn` — RETIRED (night-recvn-audit, schema v30).
  The v28-era law booked the userspace window-law counterfactual
  (`display.rs recwn_saved_bytes`):

      bytes_saved_by_recwn = (bytes_allowed / clamped) x (default - clamped)

  with `default` pinned at 128 KiB (the kernel's `tcp_rmem[0]`
  initial receive buffer), named "the conservative pole: the
  estimate errs LOW, never high". The owner's live ss -tip reading
  (2026-11-09, brave at 200kb) proved the assumption false on a
  normal WiFi link — autotuned rcv_wnd of 48-78 KB across 11
  connections (the 128 KiB default was never on the wire), 1 of 11
  connections with a BDP at or above the 40 KB clamp (the other
  ten at 1.8-14.7 KB, impossible to fill the clamp with), almost
  every socket app_limited — and the formula booked 165 MB against
  72.4 MB of allowed traffic while the honest upper bound
  recomputes to at most a few MB: 10-30x over, erring HIGH against
  the contract it named. The honest booking is zero: the JSON key
  stays reading zero, the estimate function is gone, and the
  lane's real work (the SO_RCVBUF clamp) is untouched.

- `bytes_saved_by_ecn` — the QUIC 1:1 retransmission prevention
  (kernel-booked, one-for-one with `ce_marked_bytes`). Every
  delivered CE-marked byte is a byte that never becomes a
  loss-and-retransmission pair — and a dropped byte costs metered
  quota TWICE (the lost delivery plus the retransmission that
  finally delivers it), so the one-for-one floor is the conservative
  pole: the column books exactly the marked volume, never a modeled
  multiple.

- `bytes_saved_by_edt` — RETIRED (night-quota-audit, schema v29).
  The v28 booking read `(rate x time_elapsed) - bytes_uploaded` —
  the lane's theoretical budget minus the volume actually delivered,
  the preserved-headroom counterfactual. The owner's 2026-11-09 live
  reading broke the contract the other two lanes keep: a brave at
  500kb booked 744.6 MB against a 20 MB doc-formula prediction
  (36.8x over), a python3 at 300kb booked 1.8x over — different
  ratios per cgroup because the formula's only NONZERO content is
  the budget the sender did not use. A saturated paced lane books
  nothing (the budget lands within the packet's own length); an
  idle-ish lane books `rate x capped-gap` per packet — headroom for
  an upload that was never pending. A pacer RESCHEDULES bytes; it
  does not remove them, and no cap short of zero makes the
  counterfactual honest. From v29 on the word stays at its offset
  (offset 48, the pure-append layout law) and reads zero; the
  pacing lane's ENFORCEMENT (the SO_MAX_PACING_RATE pin, the
  policed verdicts) is untouched, and its wire effect — the
  suppressed burst-retransmission storm — is the A/B harness's
  measurement, never a booked number.

- `bytes_saved_total` — the sum of the surviving lanes (the ECN
  one-for-one, plus the retired EDT and RECWN words reading zero),
  the number `status --print-json` carries and the human table
  renders as `Quota Saved: X (EDT: Y, ECN: Z, RECWN: W)`.

**The probe record.** The live proofs carry a saved row each
(`recwn-probe.sh` row 6, `ecn-probe.sh`'s saved twin, `edt-probe.sh`
row 6 — the EDT row pins its retirement live since schema v29 and
the RECWN row pins its retirement live since schema v30: the words
move ZERO over the driven legs, and a reintroduced booking
fails the probe), and the recorded runs read like this:

- A 3 MB download with RECWN active booked 18.1 MB by the
  window-law estimate — the booking night-recvn-audit retired
  (schema v30): the estimate was the counterfactual, not a wire
  measurement; the clamp's real effect is the clamped window the
  recwn-probe rows pin plus the A/B harness's wire verdict.
- A 3 MB QUIC stream saved 65 KB of retransmission storm via ECN.

**The limitation, stated plainly.** QUIC first-packet still crosses
the WiFi. We save the retransmission storms, not the initial packet.
The lanes shape what a sender is ALLOWED to push and rescue what an
honest congestion signal can rescue; they do not un-send a datagram
the wire already carried.

The headline is workload-conditional, not a single number: the
ledger's counterfactual — the ECN one-for-one alone since the EDT
and RECWN retirements (schema v29/v30) — prices the marks the
lanes delivered, while the measured A/B ground truth on a bounded
20 MB pair came back at ~0%, the enforced leg moving equal-or-more
wire than the unenforced leg on both directions (2026-11-06). A
bounded
transfer's sender never attempts the overrun the booking prices;
the overrunning workload's sender never stops, and the A/B harness
(`scripts/bench/quota-saver-ab.sh`) now carries the overrunning leg
that measures the real saving. The deep derivations (the combined-
ledger granularity concession, the datapath call sites, and the
EDT booking's retirement record) live in `OQS_ZADC_ARC.md`'s
Layer 4 section.

## Retired by verdict

Honest research includes what was tried and rejected. Both
rejections below are as load-bearing as the scales.

- **snapshot/restore — "GitOps for bandwidth" without a daemon.**
  Implemented, live-tested by the owner, and retired whole
  (NIGHT-improve-55, October 2026): a state file you must remember
  to dump before every reboot is a workflow your own script
  already owns, and pins die at reboot with bpffs anyway. A unit
  file re-applying the strict family IS the desired state.

- **Rate limit presets.** Shipped in the pre-v11 era
  (`strict --preset gaming/streaming/background`) and cut in the
  v11 surface freeze: named presets were indirection over three
  numbers the operator already knows, and the alias hid the actual
  rate from the very person responsible for it. The surface kept
  the numbers.

## Deferred by verdict

The frontier ledger — the five asks from the night-frontier-1 list
that are measured, named, and NOT built, each with the condition that
would reopen it. Honest research includes what was never started on
purpose; a silent no is the only dishonest one. The surface law every
rung rides (the owner's word, night-depth-hardening-1): no new CLI
subcommand, no new flag — depth lands inside the verbs and surfaces
that already exist, a minor bump, never a major.

- **BPF CO-RE — compile once, run everywhere.** The ask: one object
  image across kernel versions, no recompile per target. The measure
  (night-core-1, 2026-11-12): the datapath's kernel-internal field
  reads count exactly ONE (`bpf_sock.protocol`, frozen UAPI offset 12,
  two guard sites) beside helper-mediated call sites and UAPI context
  reads the kernel translates at load time, and both shipped objects
  parse to `core_relo_len = 0` — zero relocations to carry. The rustc
  `preserve_access_index` limitation is real but irrelevant: there is
  nothing to relocate. Deferred because CO-RE solves a cost this
  datapath does not pay; BTF is already the verifier's validation
  backstop and the versioned prebuilt lane carries distribution.
  Reopens when: the datapath starts reading kernel-internal structs
  directly — a structural rewrite, not a migration.

- **XDP ingress hook.** The ask: drop earlier than `cgroup_skb`, save
  stack CPU on drop-heavy ingress. Deferred: the engine is a POLICER —
  it shapes traffic to a rate; it does not exist to discard it. XDP
  runs before socket and cgroup attribution exist, so per-cgroup
  verdicts would have to be rebuilt at that layer, and a second
  hooking layer beside the cgroup-root ingress/egress pair breaks the
  one-hooking-layer design the whole engine rests on. Reopens when:
  the owner ships a pure-ingress discard product — a different tool,
  not an upgrade to this one.

- **Per-tenant hierarchical fair-share.** The ask: guaranteed,
  separate bandwidth shares between tenants (A and B) on one host.
  The state: the cgroup v2 hierarchy is already the tenancy substrate
  (subtree-aware attribution, #16's member resolution), and the DRR
  fair-shared bucket (#2) arbitrates siblings INSIDE one cgroup. The
  deferred step is the inter-tenant scheduler across sibling
  subtrees — the natural next rung, deliberately unbuilt until a real
  multi-tenant host exists to measure it honestly (the sandbox cannot
  fabricate tenancy, and a fairness claim without a measurement is
  the kind this tree refuses). Reopens when: such a host is available.

- **LSM-BPF enforcement hooks.** The ask: block socket creation by
  policy, enforcement stricter than policing. Deferred, leaning
  permanently: zyntralium is read-only by design — it taxes traffic,
  it never refuses to create it, and bypass detection answers in
  shadow, never with a kill. An LSM hook would let the tool deny
  syscalls: a different trust contract, a different threat model, a
  different review surface. Reopens when: the owner decides to ship
  a second, access-control product.

- **BPF token — unprivileged enforcement (kernel 6.9+).** The ask:
  load the enforcement programs without root. The state: the kernel
  floor (6.6 LTS since night-before-newyear-1) and root-by-design
  are pinned contracts (the surface refuses
  loudly without both — the reliable-lts-1 ledger's Q1/Q5), and the
  kernel's BPF-token delegation is its own future lane for
  unprivileged loading. Deferred until the supported floor rises past
  6.9 AND a rootless enforcement story is measured safe: attribution
  without privilege is already honest (the resolver tree proves it),
  but enforcement without privilege changes the security model this
  tool ships with. Reopens when: both conditions hold. (Watched
  2026-11-24, night-frontier-Z15: the delegation model — bpffs
  delegate_cmds/maps/progs/attachs — is stable and shipping in
  Incus/LXD, a Cilium BPF-token CFP is the loudest pending consumer,
  and neither reopen condition moved on 7.3/7.4-rc; the next watch
  rides the kernel-floor pulse, KERNEL_COMPATIBILITY.md.)

- **Dive 3's sk_storage story family — socket CV, phase FSM, story
  export (night-frontier-Z3).** The ask: sk_storage carrying the
  socket's biography (birth timestamp, observer-seen
  retransmissions, the last-16-sample ring), a kernel-side phase
  byte (ramp → steady → decay → bad, inferred from pure packet
  metrics, never kernel-internal reads), and the story export — one
  socket printed as a timeline ("born → ramped 40ms → steady
  12Mbps → degraded@T+3s → recovered → closed": what happened on
  THIS socket, in order). Deferred whole by verdict: the mechanics
  are compositions of lanes the tree already carries (the
  sk_storage hint family of schema v31/v32, the rate rings, the
  depth histogram), but every consumer they would serve is a socket
  REPORT rewrite (night-engrave) that has not been commissioned —
  state without a story-reader is cost without a customer. Reopens
  when: the owner touches the socket report again — Stage 1 (the
  socket CV value struct) climbs to NOW for free the day that
  report is a real surface.

- **Resolution transparency (`--resolve`, Dive 4's -4000m rung).**
  The ask: `zyntralium targets netns://x` printing the resolution
  CHAIN — URI → netns inode → cgroup path → pinned programs — the
  target not just answered but explained. Deferred by verdict: the
  substance already exists (every resolver failure names its
  discovery tip; the drift alarm, #20, verifies the identity the
  chain pinned) and what remains is a read-only verb plumbing those
  facts into one printout — a convenience surface, not a capability
  gap. Reopens when: an operator surface (a dashboard, a support
  flow) needs the chain as text more than the estate needs its next
  enforcement feature.

- **The clamp ladder's deep rungs — the per-socket clamp (-4000m)
  and the self-auditing clamp (-8000m).** The asks, stacked beneath
  #19's refusal: sk_storage carrying a per-socket EWMA RTT so the
  clamp's granularity is the socket, not the cgroup; and, after
  shaping is applied, the observability layer measuring
  achieved-vs-honest-ceiling and grading its own advice ("clamp
  verified: 94% of the honest ceiling") — a closed loop with no
  enforcement step in it, the observer auditing the limiter.
  Deferred by verdict: #19's bracket refusal is the honest surface
  both open through, and the rungs ride the same deferred floor as
  Dive 3's story family (per-socket state wants sk_storage, the
  self-audit wants a story reader to grade against). Reopens when:
  the refusal starts being felt in the field — a measured
  mixed-fleet surface the bracket cannot serve honestly.

- **Emit-on-change histogram (-9000m).** The ask: the kernel itself
  detects drift in the distribution's shape (a bucket's delta
  crossing a threshold) and the ringbuf speaks only when the story
  changes — silence as the default state, emission as the event.
  Deferred by verdict: the mechanics compose lanes the tree already
  carries (the depth histogram, the ringbuf paths), but the
  threshold is the research problem — when does a shape change MEAN
  something — and a mis-tuned threshold fails both ways at once:
  silence on a real drift, or the same periodic flood wearing a
  smarter hat. Reopens when: field measurements across real traffic
  shapes exist to tune the threshold honestly. (Watched since
  2026-11-24, night-frontier-Z16, D15: the reopen condition now has
  a standing instrument — the field sensor's log
  ([FIELD_EVIDENCE.md](FIELD_EVIDENCE.md)), whose traffic-shape watch
  records depth-histogram reads across real workload classes; the
  condition is judged against the log's accumulated entries when a
  graduation is proposed, and the reopen stays the owner's call.)

- **The mirror — zyntralium publishing its own per-packet tax
  (night-frontier-Z6) — LANDED at night-frontier-Z22.** The deferred
  rung above closed every condition by measurement and then landed on
  the owner's call: the walk room Z14 measured open, the b2b shape
  and shipped func_info the Z13/D11 census proved (the observer's
  in-process surface condition dissolved with the target — the
  mirror rides the ENFORCER, whose maps are pinned estate-wide), and
  the shape lessons from the three refusals landed as laws (the
  wrapper's one convergence point, the scratch-slot clock capture
  outside the verdict lattice, the b2b callee's own frame, the clz
  bucket law, the branch-free record law). The full story, the
  shape, and the falsification gate live in the night-frontier-Z22
  section above; the ledger re-prices the walk on landing (the
  growth law names the numbers), the battery's anti-gimmick row
  proves the block on real traffic, and the JSON surfaces publish
  what the datapath itself measured. Retired from the deferred list:
  the ask that waited two depths for its walk room shipped in one.
- **Bypass three-way reconciliation (night-frontier-Z8, D6 — the low
  rung).** The ask: cross the three instruments the tree already
  carries — the bypass.rs interface-delta shadow audit (scale 10),
  the apply-side cgroupfs liveness census (night-total-hardening-1
  find 1), the observer census maps — inside the status/depth JSON
  that already exists, so a cgroup alive in cgroupfs that books zero
  observer rows while its interface delta is nonzero names the
  bypass class the interface-only delta cannot (namespace-hosted
  workloads exiting another interface). Shadow only; detection never
  enforcement. Deferred because the audits call the bypass lane PEAK
  and a new lie-class surface must earn its place — no field
  evidence exists of a bypass class the delta misses, and a marginal
  deepening built without a witnessed miss is innovation for its own
  sake. Reopens when: a user-reported bypass class lands that the
  interface-only delta demonstrably cannot see. (Watched since
  2026-11-24, night-frontier-Z16, D15: the reopen condition now has
  a standing instrument — the field sensor's log
  ([FIELD_EVIDENCE.md](FIELD_EVIDENCE.md)), whose witnessed-miss watch
  books the bypass-audit windows and session invisibilities daily
  use surfaces; the graduation names the entries, and the reopen
  stays the owner's call.)

## Reading order for a new maintainer

`ebpf/src/schema.rs` (the version-by-version contract history) →
`ebpf/src/mmspa.rs` + `drr.rs` (the budget core) → `enforce.rs`
(the verdict path) → `src/cli/surface.rs` (the frozen grammar) →
`docs/PHILOSOPHY.md` (why it is shaped this way at all).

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

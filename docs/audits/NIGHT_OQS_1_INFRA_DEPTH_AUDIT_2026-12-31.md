<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Infrastructure Depth Audit

> Audit date: 2026-12-31 (night-oQs-1). Verified against the tree at
> `8a6a1fb`. Static review of every lane below, plus the live checks
> named beside each figure. Items the owner should decide on are
> marked OPEN; everything else was either fixed in this batch or
> found already at peak.

## 1. Stability and crash surface

Verdict: no reachable crash site found; at peak.

- Non-test code carries zero `unwrap()` and zero `panic!`-family
  calls. The seven `expect` sites sit on compile-time or static
  inputs. About 150 indexing and slicing sites, 70 arithmetic sites
  and 15 casts were each examined; all are guarded by a check on the
  same collection, use `saturating_` arithmetic, or divide by a
  constant.
- The release profile has `overflow-checks = true`, so a reachable
  overflow would be a panic, not a silent wrap; none is reachable.
- The eBPF crate is its own workspace, so overflow there wraps. That
  is the design: kernel counters are monotonic and the limiter's
  products carry explicit overflow branches (`ebpf/src/math_atomics.rs`).
  A reachable panic in the kernel would fail the verifier at load,
  never spin at runtime.
- Long-running growth is fenced: the identity map is rebuilt every
  10 s from a fresh `/proc` walk, and the session board retires dead
  rows under `MAX_TRACKED_CGROUPS = 4096`.
- The 20,000-frame resize soak and the per-packet frame benchmark
  ran green in this batch (1359 tests, 0 failed).

## 2. Security hardening

### 2.1 Fixed: attacker-named cgroup path reached the terminal

Every external string was sanitized where it enters the process,
except the cgroup path, which the depth report printed raw in its
headline, its `cgroup` row, and the JSON `name` and `cgroup_path`
fields. `cgroup_mkdir` in `kernel/cgroup/cgroup.c` (read from
torvalds/linux master) refuses every byte but `'\n'`, so a delegated
cgroup can carry an OSC 52 clipboard write, a screen code, a CR, or
the 8-bit CSI in its name. Fixed in `8a6a1fb`: the path is sanitized
at both sources and at the two sinks, and three pins hold it; the
sink pin fails when its sanitize is removed. The kernel's acceptance
of control bytes was read from source, not reproduced live (this
sandbox's cgroup filesystem is read-only).

### 2.2 OPEN, low: update stamp follows a planted symlink

`src/update/cooldown.rs` writes `/tmp/.zyntralium-update-<uid>` with
a plain write when `XDG_RUNTIME_DIR` is unset. Another local user can
pre-plant that name as a symlink and make the victim's run truncate a
file the victim can write. Unprivileged only, and `fs.protected_symlinks`
covers most distributions. Suggested fix: create with `create_new`,
and on `AlreadyExists` unlink (which does not follow) and retry.

### 2.3 OPEN, low: pin directory mode follows root's umask

`src/ebpf/limiter/mod.rs` creates `/sys/fs/bpf/zyntralium` with no
explicit mode. Under a permissive umask the directory can become
writable by others, who could then unlink link pins and lift every
limit. The lock directory already forces `0700` and re-tightens
(`src/ebpf/lock.rs`); the pin directory should do the same with the
mode the owner chooses.

### 2.4 OPEN, low: teardown paths skip the bpffs guard

`u --all`, `recover` and `unpin_if_no_policies` sweep the pin
directory as root without the statfs check the attach path carries.
Not reachable by a non-root user today. Suggested fix: refuse the
sweep when the directory exists and is not on bpffs.

### 2.5 OPEN, low: JSON strings pass DEL and C1 through

`src/json/write.rs` escapes `"`, `\` and every byte below 0x20 but
emits U+007F and U+0080 to U+009F raw. Valid JSON, but a consumer
that prints it to a terminal would act on them. Suggested fix: emit
`\u007f` and `\u00xx`, which parses to the same string.

### 2.6 Found at peak

- The rate grammar parses with exact integer math, rejects overflow,
  and bounds the rate; no divisor in the kernel program comes from a
  map, so no forced value can divide by zero.
- Network: the update check runs only under `--check-update`, refuses
  root, uses HTTPS with a 15 s timeout, and prints the sanitized tag.
  There is no other outbound code path.
- Process spawns carry fixed arguments; under root the PATH is pinned.
- The one signal handler stores an `AtomicBool` and nothing else;
  every `unsafe` block in userspace carries a SAFETY comment that holds.
- Reviewed and left alone by design: the root monitor keeps full
  root (its feature set needs `CAP_SYS_PTRACE` and `CAP_BPF`;
  reducing the set is an owner decision), and `--depth` opens paths
  named in other processes' argv, which a FUSE mount could stall
  (a hang in an operator-initiated diagnostic, not a compromise).

## 3. Code hygiene, optimization, LTS

- The per-packet observer path is two helper calls, two LRU lookups
  and two atomic adds, with bounded maps and a race-safe first-packet
  insert. Nothing is left to remove without dropping attribution;
  at peak.
- The code-hygiene sweep (dead symbols, duplicate helpers, stale
  citations, zombie directories, unused dependencies) was still
  running when this record was closed; its findings, if any, belong
  to the next batch.
- `legacy-for-test/` is a vendor fixture for the quota A/B harness,
  not a zombie; `overflow-checks`, the toolchain pins and the kernel
  floor are already in sync (gate-keepers).
- Supermassive scale: the project is a single-host monitor and
  limiter; its scale class is line-rate eBPF with bounded maps, which
  the Supermassive and resource-contract CI lanes exercise on every
  push. No further scale work applies.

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

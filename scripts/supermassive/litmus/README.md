<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# Belt litmus suite (night-frontier-Z36)

Litmus tests for the two belt cuts of
[the ISA law record](../../../docs/research/NIGHT_Z36_ISA_LAW.md),
each written in the three seats' own instruction forms for
[herd7](https://github.com/herd/herdtools7). They are evidence inputs,
not a CI gate: herd7 is not installed by the lanes. The quoted
verdicts were recorded with herdtools7 7.58 (Debian package
`herdtools7 7.58-2`) and the models the package ships.

## The seats

- `*-x86.litmus`: X86 under `x86tso.cat`. herd7's X86 implements no
  XADD or CMPXCHG, and every locked instruction carries one ordering
  class, so the winning zero CAS is an `XCHG` (implicit lock) and the
  credit a `LOCK ADD`.
- `*-a64.litmus`: AArch64 under `aarch64.cat`, the Linux v6.12 LSE
  lowering of the datapath's BPF encodings: `CASAL` for `cmpxchg`,
  `LDADDAL` for `fetch_add`, plain `LDR`/`STR` for the volatile loads
  and stores.
- `*-bpf.litmus`: BPF under `bpf.cat`, the LKMM-based BPF memory model
  that ships in herdtools7, with RFC 9669 encodings.

## The cuts and their recorded verdicts

`Sometimes n m` counts final states that satisfy the condition.

| Cut | x86tso.cat | aarch64.cat | bpf.cat |
| --- | --- | --- | --- |
| `belt-cut`: the four-event witness, A zeroes then stamps, B reads stamp then stock | Never 0 3 | Sometimes 4 4 | Sometimes 1 3 |
| `belt-fresh`: a dead credit is chained before the generation bump, the belt's plain stock read may return the initial zero | Never 0 5 | Sometimes 1 5 | Sometimes 1 3 |
| `belt-fresh-nochain`: the same, chain broken | Sometimes 1 3 | Sometimes 1 3 | Sometimes 1 2 |
| `belt-fresh-fixed`: the belt reads stock with a returning RMW | Never 0 9 | Never 0 5 | Never 0 3 |
| `belt-fresh-fixed-nochain`: the same, chain broken | Sometimes 1 7 | Sometimes 1 3 | Sometimes 1 2 |

Each freshness `Never` row has a `Sometimes` control beside it. The
four-event cut has no control row: its condition is shown satisfiable
by the weak seats in the same row.

## The chain premise

The freshness cut adds a premise the datapath does not draw: the dead
credit is performed before the generation bump, through a release
store and an acquire load on a flag, and the bump actor's own store is
a release store (on BPF, a returning RMW, since the ISA has no release
store). Plain stores after a conditional branch float on the weak
seats: LB with a control dependency alone is allowed under both
`aarch64.cat` and `bpf.cat`, so a branch cannot carry the chain. The
real bump is a syscall; the release store stands for the ordering that
path's own locking provides. That stand-in is an assumption, not a
measurement. The belt thread itself reads the generation with a plain
load, exactly as `mmspa_resolve` does.

## Reproduce

From the repository root with herd7 7.58 installed:

```sh
herd7 -model x86tso.cat scripts/supermassive/litmus/belt-fresh-x86.litmus
herd7 -model aarch64.cat scripts/supermassive/litmus/belt-fresh-a64.litmus
herd7 -model bpf.cat scripts/supermassive/litmus/belt-fresh-bpf.litmus
```

The architecture header on line one selects the assembler; the
`-model` flag names the model. The arithmetic mirror of these cuts
that rides the verifier battery is in
[verifier-isa-transfer.py](../verifier-isa-transfer.py).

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

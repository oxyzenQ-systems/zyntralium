<!--
  SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
  SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
-->

# NIGHT-Z36 — The ISA law (D39)

Which parts of [D17](NIGHT_Z17_INTERLEAVING_CENSUS.md) survive when
plain observations move? The token equation and debt cap admit a
transfer by successful effects. Replaying every observed value in
actor order is a stronger claim. A four-event cut separates them.

## From object to machine code

[D18](NIGHT_Z18_ATOMICITY_CENSUS.md) counts the ELF.
[D19](NIGHT_Z19_ORDERING_CENSUS.md) pins source intent.
[RFC 9669, section 5.3](https://www.rfc-editor.org/rfc/rfc9669.html#section-5.3)
defines the atomic operations and their atomicity, and says nothing
about ordering between them. The encodings used here carry no Rust
success/failure ordering pair. A source change can leave the opcode
unchanged. Neither the flag for returning the old value nor a volatile
source access supplies a portable fence.

The Supermassive verifier battery passes `--jit` to the budget harness
after staging Capstone 5.0.6 in the guest. During the real strict apply,
[the census](../../scripts/supermassive/verifier-jit-census.py) opens
each loader pin and holds its fd across both BPF_OBJ_GET_INFO_BY_FD
calls. This reads the same kernel images behind `bpftool prog dump jited`
even when the tool refuses the command with "No JIT disassembly support".
No raw addresses or dump files are published. Run the live check as
root inside a disposable x86-64 guest with JIT and image access enabled.
Missing bytes, duplicate IDs, wrong program types, invalid function
lengths and partial decoding fail. The budget harness owns teardown.

| Per direction | ADD | CMPXCHG | FETCH_ADD | XCHG | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| D18 enforcement section and live main function | 23 | 77 | 9 | 0 | 109 |
| D18 shared ELF .text | 13 | 10 | 2 | 1 | 26 |
| Live subprograms combined | 13 | 7 | 2 | 1 | 23 |
| Complete translated program and JIT | 36 | 84 | 11 | 1 | 132 |

Measured with QEMU TCG on Alpine 6.6.142-0-lts and Debian
6.12.117+deb13-amd64, both enforce_dl and enforce_ul, using the
prebuilt objects in a local static musl debug build. The three-CAS
difference already exists in the kernel's translated program. The
measurement does not localize the cause to a particular loader or
verifier pass. The gate permits only the full D18 callee population
or this precise delta. It independently requires the **entire ordered
sequence** of translated atomic families to match the decoded JIT.
The first function is delimited by jited_func_lens, never by counting
up to 109. This verifies families and width, not effective addresses,
register allocation, or semantic equivalence of surrounding code.

On [x86-64](https://github.com/torvalds/linux/blob/v6.12/arch/x86/net/bpf_jit_comp.c),
count locked 64-bit memory ADD, XADD and CMPXCHG. Count memory XCHG
once with either spelling. The two tested kernels emitted an explicit
prefix even on XCHG. The unprefixed case is covered by a decoder
fixture. A register exchange and an immediate containing lock bytes
contribute nothing. Width changes, family swaps, an unlocked CAS,
a shifted function boundary and truncated instructions have negative
controls. The ELF totals alone would miss several of these faults.

## Successful-effect transfer

Fix one map-entry lifetime per key and a finite history. Project onto
successful writes and RMWs of the budget words. Retain the arguments
that led to each effect, including stale observations. Drop failed
attempts and bookkeeping that cannot feed these words. Use the
following explicit premises.

1. Each aligned word is coherent. A successful RMW reads its immediate
   coherence predecessor and commits exactly once. No aliasing, torn
   accesses, replacement or eviction within a lifetime. Birth is the
   single NOEXIST winner and starts a zero leaf. Policy changes are
   external to the token equation.
2. Coherence and the required preserved order edges jointly admit an
   acyclic order on **whole committed effects**. This is a target
   premise. Acyclicity on individual micro-operations alone would not
   justify contracting arbitrary pairs. For the paths below, same-word
   updates preserve order and across words either the first successful
   effect orders following writes or the second orders preceding writes.
3. The physical effects and arithmetic are those of
   [the segments](../../proofs/src/interleave_segments.rs). Keep D17's
   representability domains, including headroom for refill and leaf
   additions, and sufficient ghost-counter width. Each landed draw
   credit consumes its own earlier take exactly once, in the same
   amount. A forgiveness follows its own successful payment.

On x86 the locked operations provide the required edges. TSO still
allows unrelated store/load relaxation. On
[arm64 Linux v6.12](https://github.com/torvalds/linux/blob/v6.12/arch/arm64/net/bpf_jit_comp.c)
the assumed LSE forms are CASAL, LDADDAL and SWPAL, with relaxed
STADD for non-fetch addition. The exclusive fallback uses LDXR/STXR
for relaxed addition and a successful STLXR followed by DMB ISH for
the stronger cases. A compare mismatch can skip that barrier.
The argument uses **no acquire from a failed CAS**. It also allows
a relaxed draw credit after the ordered take. The count of 23 alone
cannot establish that every non-fetch add is a statistics write.

| Family | Retained effects and justification |
| --- | --- |
| Refill R1–R5 | Optional seed burn, stamp ownership or heal, owned credit, optional cap burn, fraction write. The CAS fixes each burn against current stock. The add contributes its actual increment to entered. A stale fraction is an input. |
| Consume C | Successful sufficiency CAS subtracts exactly the spent amount. Failed attempts and insufficient observations leave stock unchanged. |
| Draw D1–D4 | Stamp then take then credit, or stamp then rollback. The pool debit arms inflight. The leaf credit cancels it. D2 orders D3 even under the weaker add premise. |
| Debt X, P1–P2 | A charge can commit only against the compared debt and under the cap. Payment moves stock to paid. Forgiveness subtracts at most the fresh compared debt. Failure can leave payment unpaired. |
| Belt B1–B2 | The successful zero moves the entire compared stock to burned. A stamp after success or an empty observation changes no token. No token deduction follows from a stamp alone. |
| Mutation M, init I | A generation change has zero stock delta. A zero birth contributes zero exactly once. |

**Proof.** Topologically sort the projected order. Induct over the
prefix length. At a successful CAS the current replay word equals the
coherence predecessor, hence the compared value. At an add the same
predecessor gives the same sum. A plain store carries the retained
value. Other words are unchanged. Thus the replay reproduces each
physical update and final budget word. The path edges ensure every
credit finds its own inflight debit, even with incomplete actors.
For each prefix the signed change in

```text
pool + leaf + inflight + spent + paid + burned - entered
```

is zero by the corresponding row. At birth or genesis this equals
the initial stock. For debt, a successful charge writes at most the
cap and forgiveness never increases debt. Induction gives the bound
max(initial debt, cap). This proves P1 and P2 for arbitrary finite
histories under the premises, without needing sequential consistency
of the discarded reads or any limit on the number of actors.

[The executable check](../../scripts/supermassive/verifier-isa-transfer.py)
checks the segment roster, the shipped belt shapes, signed coefficients,
paired paths and every adjacent order obligation. It rejects a lost
inflight debit and a weakened take. The table is a reviewed abstraction.
The induction above is a mathematical argument. The checker does not
derive the abstraction from Rust, prove the Arm memory model, or rerun
D17's Kani harnesses.

## Why the reads are separate

Start with stamp 0 and stock 1. A wins the 1-to-0 CAS then publishes
stamp 1. B compares against generation 2, so either stamp leads to the
stock read. Under SC, observing stamp 1 and stock 1 would require

```text
zero < publish < read_stamp < read_stock < zero
```

Dropping just the read/read edge admits the order read_stock, zero,
publish, read_stamp. Enumeration gives three SC pairs and four with
floating loads. B's CAS against 1 then fails on zero. The extra
observation does not mint tokens. This is a counterexample to
observation-preserving replay, not a measurement on Arm hardware.
The models below admit it on the weak seats and refuse it on x86-64.
Generation certification closes no further here. Cross-verb
happens-before, liveness and a native arm64 kernel lane remain open.
No datapath change follows from this witness alone.

## The three seats under herd7

[herdtools7 7.58](https://github.com/herd/herdtools7) checked both
belt cuts under three published models: `x86tso.cat`, `aarch64.cat`
and `bpf.cat`. The third is an ordering model for the BPF ISA itself,
based on LKMM and maintained in the herd project by kernel
developers. It sits exactly where the encodings are silent:
single-location coherence, no thin air, dependency order, and
returning atomics (cmpxchg, fetch_add, xchg) as full barriers. It is
in neither RFC 9669 nor the kernel tree, so it is cited as the herd
project's model.

The [suite](../../scripts/supermassive/litmus/README.md) is native
assembly per seat: locked `XCHG` and `LOCK ADD` on x86-64 (herd7's X86
implements no XADD or CMPXCHG; every locked instruction carries one
ordering class), the v6.12 LSE forms on Arm, and the RFC encodings on
BPF. The freshness cut adds a premise the datapath does not draw: the
dead credit is chained before the generation bump, through a release
store and an acquire load on a flag, and the bump actor's own store is
a release store. Plain stores after a conditional branch float on the
weak seats, so a branch cannot carry the chain. The real bump is a
syscall; the release store stands for the ordering that path's own
locking provides. That stand-in is an assumption, not a measurement.
The belt thread reads the generation with a plain load, as the source
does.

| Cut | x86-TSO | ARMv8 | BPF |
| --- | --- | --- | --- |
| Four-event witness above | Never 0 3 | Sometimes | Sometimes |
| Empty fast path, dead stockpile chained before the bump | Never 0 5 | Sometimes | Sometimes |
| The same, chain broken (in-flight credit) | Sometimes | Sometimes | Sometimes |
| Returning-RMW read, chained | Never 0 9 | Never 0 5 | Never 0 3 |
| The same, chain broken | Sometimes | Sometimes | Sometimes |

**Reading the table.** The four-event witness is now the models' own,
not a stated relaxation. On x86-64 the locked RMW orders the stamp
write after the zero and TSO keeps loads in order, so the cut is
refused. The second row is the empty fast path's freshness, and it is
a door only TSO keeps shut: under the ordered chain the credit is
performed before the bump, the belt's CPU has observed the bump, and
its plain load still returns the initial zero. D17's P4 reads "a
currently-stamped leaf holds zero dead tokens". Here the stamp
certifies the whole dead stockpile, the class the gated belt closed in
value semantics. Conservation holds throughout (the tokens are real),
and the control row shows which part is old: with the chain broken,
the in-flight credit, D17's priced quantum residual, lands on every
model. P4's conservative tier therefore transfers to x86-64 and fails
at the stockpile bound on ARMv8 and in the BPF model. A returning RMW
reads its immediate coherence predecessor and closes the door on every
seat; its control proves the `Never` is not vacuous.

**Consequence.** No bytes changed. The fix is one line, a returning
RMW in place of the belt's plain read, and it moves every pin behind
it: the D18 census, the JIT census, the prebuilt lane and D19's
volatile population. It is an owner decision. Until then the arm64
host build carries the stockpile-bounded certification as a named
residual, and the x86-64 seat carries P4's conservative tier under
TSO.

## Reproduction

With Python 3.10+ and Capstone 5.0.6, run from the repository root.

```sh
python3 scripts/supermassive/verifier-isa-transfer.py
python3 scripts/supermassive/verifier-jit-census.py --self-test
# Inside the verifier guest with the matching binary and repository
python3 scripts/supermassive/verifier-budget-test.py --jit --binary /opt/zyntralium/zyntralium
```

For already pinned programs use `verifier-jit-census.py --live`.
The reader closes its descriptors and changes no BPF state. Reverting
the verification change removes the additional CI checks and guest
dependency without a map migration.

With herdtools7 7.58 installed, the seats reproduce from the
repository root:

```sh
herd7 -model x86tso.cat scripts/supermassive/litmus/belt-fresh-x86.litmus
herd7 -model aarch64.cat scripts/supermassive/litmus/belt-fresh-a64.litmus
herd7 -model bpf.cat scripts/supermassive/litmus/belt-fresh-bpf.litmus
```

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

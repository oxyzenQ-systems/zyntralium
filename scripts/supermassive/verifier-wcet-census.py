#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.
# LOC_EXEMPT: one self-contained harness by design, the verifier-budget-test
# family precedent — the ELF walk, the insn decoder, the call/exit/loop
# classifiers, the ledger comparator, and the self-test red team in one file
# so the lane's every law is readable in one sitting; splitting means a
# module package, not a script (the same tracked debt the family carries).

"""verifier-wcet-census.py — the verdict path's static instruction census
and the per-path instruction certificate (night-frontier-Z30 D31, the
certificate night-frontier-Z32).

THE HOLE: the estate prices its verifier walk (night-frontier-Z9, the
verified_insns budget ledger — 143228 / 134599 states on the head
envelope) and measures its own runtime cost (night-frontier-Z22/Z24,
the self-cost mirror — the sampled nanoseconds the JSON surfaces
publish), but NOTHING pins what the shipped bytes themselves carry:
the static instruction mass per program, the call census (helpers by
id, callees by resolved name), the loop and exit shapes, and the
relationship between the static mass and the verifier's price — the
walk multiplier, the one number that names how much headroom a
verified_insns raise really leaves.

THE INSTRUMENT: a raw ELF walk over the two prebuilt objects
(ebpf-prebuilt/, the byte-identical-by-construction lane the dual-
builder witness ties to the manifest pins) — pyelftools for the
sections/symbols/relocations, a hand-rolled 8-byte BPF insn decoder
(the frozen ISA: LD_IMM64's 16-byte pair, the 0x05/0x06 jump
families, the 0x85 call and its src_reg spellings, the 0x95 exit,
the 0xDB atomic DW RMW), the b2b call targets resolved through the
relocations (R_BPF_64_32: a FUNC symbol names its own target; a
section symbol carries the addend rule target=(imm+1)*8 — the rule
the first walk verified against the shipped bytes: call@778 -> imm
1146 -> (1146+1)*8 = 9176 = selfcost_tail's own .text offset).

THE PATH CERTIFICATE (night-frontier-Z32 — the D31 reopen,
closed on the bytes as they ship): the per-path worst-case
instruction bound is now READ from the shipped bytes, with zero
bytes changed. The first refusal counted backward jumps (53 / 48)
and read them as bounded retry loops; the true cycle census (Tarjan
over the real edges — JA by its 16-bit offset, both sides of every
conditional jump, the companion slot skipped) found that only ONE
backward jump per enforcement program closes a cycle: a counted
for-loop (a 32-bit latch `if R != C` on a callee-saved counter —
or its De Morgan mirror `if R == C` to the exit, the spelling the
Z35 bytes flipped the walk loop to — one increment inside, an
immediate init outside, nothing between the init and the entry) whose trip count sits in the ELF as the latch
immediate — 32 — and the rest are merged-epilogue gotos closing
nothing. The three cyclic compiler builtins (bcmp, memcmp, memmove)
are dead emissions no program reaches. Per program the census now
pins cfg_cycles (the TRUE cycle count), loop_bound (the proven trip
count) and path_bound (the longest path from entry to exit over the
walks the proven trips allow — callees inlined at the site, helpers
as one instruction, the counted loop at its proven trips) — "on any
input the verdict path executes at most path_bound BPF
instructions". Three laws gate the bound and refuse by name: the
call graph is acyclic, every reached body is a DAG or the one
counted shape, and every helper is plain (an allowlist by id — a
tail call, a callback or a loop helper voids the bound). Branch
feasibility is not modeled: the bound is the CFG's longest path —
sound on every input, possibly loose (a branch the bytes cannot
take may still be counted; the walk's own early exit — the helper
returning 0 — cuts the trips, never adds).
The reshape lever (one attempt plus fail-open) stays an owner act
for tightness, never a precondition.

THE LAWS (each enforced by --assert against
scripts/supermassive/verifier-wcet-ledger.json, the Z9 growth law
verbatim: any drift is a red row, a raise names its number and
reason in the row's history):
  * the mass law — per program: the exact static insn count, exits,
    ja/cjmp/back-edge/atomic-DW/ldimm64 shapes;
  * the call law — per program: the helper census by id and the
    b2b census by resolved callee;
  * the callee law — per .text function: the exact insn mass;
  * the Z18 reconciliation — this census's atomic-DW counts equal
    the committed verifier-atomic-shape.json populations (the two
    instruments meet at a number; neither can drift while the other
    holds);
  * the publication law — the committed Rust constants the binary
    publishes (src/ebpf/render/verdict_bound.rs) equal the ledger's
    enforce_dl/enforce_ul masses (the three-way lock: object <->
    ledger <-> the bytes the binary itself carries);
  * the path law — per program: cfg_cycles, loop_bound and
    path_bound as the census proves them from the bytes, any
    refusal a red row naming the law it broke.

Usage:
  python3 scripts/supermassive/verifier-wcet-census.py            # the census
  python3 scripts/supermassive/verifier-wcet-census.py --assert   # the gate
  python3 scripts/supermassive/verifier-wcet-census.py --live \\
      --binary /opt/zyntralium/zyntralium   # the publication check
  python3 scripts/supermassive/verifier-wcet-census.py --self-test

Rootless by nature (a raw ELF walk, no kernel, no disassembler —
pyelftools the one import, lifted where the walk runs);
--live needs the installed binary only; --self-test needs nothing
installed at all — synthetic instruction streams, the recognizer's
red team (ci.yml's rootless self-test row).
"""

import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
LEDGER_PATH = SCRIPT_DIR / "verifier-wcet-ledger.json"
ATOMIC_SHAPE_PATH = SCRIPT_DIR / "verifier-atomic-shape.json"
BUDGET_LEDGER_PATH = SCRIPT_DIR / "verifier-budget-ledger.json"
OBJECTS = (
    REPO_ROOT / "ebpf-prebuilt" / "zyntralium-limiter.o",
    REPO_ROOT / "ebpf-prebuilt" / "zyntralium-observer.o",
)
CONSTS_PATH = REPO_ROOT / "src" / "ebpf" / "render" / "verdict_bound.rs"

# The frozen BPF ISA spellings this decoder consumes (the Z18 census's
# own precedent: the opcode constants are the contract, hand-read from
# the ISA, never imported from a disassembler).
OP_LDIMM64 = 0x18
OP_ATOMIC_DW = 0xDB
OP_CALL = 0x85
OP_EXIT = 0x95
OP_JA = 0x05
RELOC_CALL = 10  # R_BPF_64_32
CALL_SRC_HELPER = 0
CALL_SRC_B2B = 1

# The program inventory: (symbol, section) pairs per object — the
# loader's own program set, the budget ledger's roster.
PROGRAMS = {
    "zyntralium-limiter.o": (
        ("enforce_dl", "cgroup_skb/ingress"),
        ("enforce_ul", "cgroup_skb/egress"),
        ("zyntralium_recwn", "sockops"),
        ("zyntralium_pace", "sockops"),
    ),
    "zyntralium-observer.o": (
        ("observe_ingress", "cgroup_skb/ingress"),
        ("observe_egress", "cgroup_skb/egress"),
    ),
}

# The canonical callee names (the Z13 census's own vocabulary: the
# mangled Rust symbols canonicalize to the names the ledger and the
# docs carry; the compiler builtins keep their own).
CANONICAL_CALLEES = (
    "hist_record",
    "quic_flow_key",
    "selfcost_tail",
    "ring_verdict",
    "ecn_rescue",
)


def canon_callee(name: str) -> str:
    for c in CANONICAL_CALLEES:
        if c in name:
            return c
    return name


def fail(msg: str) -> None:
    print(f"FAIL: wcet census: {msg}")
    print(f"::error::wcet census: {msg}")


def info(msg: str) -> None:
    print(f"Z30: {msg}")


def dis(data: bytes) -> list:
    """The 8-byte insn stream, LD_IMM64's companion slot skipped (the
    decoder's own law: the stream is walked by INDEX, and every jump
    offset counts the companion slot exactly as the verifier does)."""
    out = []
    i = 0
    n = len(data) // 8
    while i < n:
        op, ds, off, imm = struct.unpack_from("<BBhi", data, i * 8)
        out.append((i, op, ds, off, imm))
        i += 1
        if op == OP_LDIMM64:
            i += 1
    return out


def is_cond_jump(op: int) -> bool:
    return (op & 0x07) in (0x05, 0x06) and (op & 0xF0) in (
        0x10,
        0x20,
        0x30,
        0x40,
        0x50,
        0x60,
        0x70,
    )


def walk_object(path: Path) -> dict:
    """One object's complete census: the programs' masses and call
    inventories, the .text callee masses, and the b2b resolution
    table (func-symbol relocs by st_value; section-symbol relocs by
    the addend rule the first walk verified)."""
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            raise RuntimeError(f"{path.name} carries no symbol table")
        sym_by_idx = [s for s in symtab.iter_symbols()]
        sec_by_idx = list(elf.iter_sections())
        shndx_of = {s.name: i for i, s in enumerate(sec_by_idx)}

        funcs = {}
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                funcs.setdefault(s["st_shndx"], []).append((s.name, s["st_value"], s["st_size"]))

        reloc_by_sec = {}
        for sec in elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_REL", "SHT_RELA"):
                reloc_by_sec[sec.name.replace(".rel", "")] = {
                    r["r_offset"]: r for r in sec.iter_relocations()
                }

        text_idx = shndx_of.get(".text")
        # The builtins share names; canonicalize them whole.
        text_funcs = {v: (canon_callee(n), sz) for (n, v, sz) in funcs.get(text_idx, [])}

        census = {"programs": {}, "callees": {}}
        for off in sorted(text_funcs):
            name, size = text_funcs[off]
            census["callees"][name] = {"insns": size // 8}

        for prog_name, prog_sec in PROGRAMS.get(path.name, ()):
            sec = elf.get_section_by_name(prog_sec)
            if sec is None:
                raise RuntimeError(f"{path.name} has no {prog_sec} section")
            shndx = shndx_of[prog_sec]
            cand = [x for x in funcs.get(shndx, []) if x[0] == prog_name]
            if not cand:
                raise RuntimeError(f"{path.name}: no symbol for {prog_name}")
            _, val, size = cand[0]
            data = sec.data()
            insns = dis(data)
            sub = [x for x in insns if val <= x[0] * 8 < val + size]
            relocs = reloc_by_sec.get(prog_sec, {})
            helpers = Counter()
            b2b = Counter()
            shape = Counter()
            exits = 0
            backs = 0
            for i, op, ds, off, imm in sub:
                shape[hex(op)] += 1
                if op == OP_LDIMM64:
                    shape["ldimm64"] += 1
                elif op == OP_ATOMIC_DW:
                    shape["atomic_dw"] += 1
                elif op == OP_JA:
                    shape["ja"] += 1
                elif op == OP_EXIT:
                    exits += 1
                elif is_cond_jump(op):
                    shape["cjmp"] += 1
                elif op == OP_CALL:
                    src = (ds >> 4) & 0x0F
                    if src == CALL_SRC_HELPER and imm >= 0:
                        helpers[imm] += 1
                    elif src == CALL_SRC_B2B:
                        r = relocs.get(i * 8)
                        if r is None:
                            raise RuntimeError(
                                f"{prog_name}: b2b call at {i} carries no relocation"
                            )
                        sym = sym_by_idx[r["r_info_sym"]]
                        if sym.name and sym["st_info"]["type"] == "STT_FUNC":
                            target = canon_callee(sym.name)
                        elif sym.name == "" or sym["st_info"]["type"] == "STT_SECTION":
                            # The section-symbol addend rule: the callee's
                            # .text byte offset is (imm + 1) * 8.
                            target_off = (imm + 1) * 8
                            if target_off in text_funcs:
                                target = text_funcs[target_off][0]
                            else:
                                raise RuntimeError(
                                    f"{prog_name}: call at {i} names no callee "
                                    f"(addend {imm} -> {target_off})"
                                )
                        else:
                            raise RuntimeError(f"{prog_name}: call at {i} names {sym.name!r}")
                        b2b[target] += 1
                    else:
                        raise RuntimeError(
                            f"{prog_name}: call at {i} carries src_reg {src} — "
                            "a spelling this census does not know (the "
                            "pseudo-func family the bound refuses to guess)"
                        )

            # The backward-jump census: any jump whose target sits at
            # or behind its own site — the merged-epilogue gotos and
            # the one counted loop's latch, counted alike. The count
            # is the D31 figure kept verbatim (53 / 48); it counts
            # SYNTAX, never cycles — the TRUE cycle census is the
            # certificate's cfg_cycles below (one per enforcement
            # program; the backward jumps the first refusal read as
            # retry loops close nothing).
            for i, op, ds, off, imm in sub:
                if op == OP_JA or is_cond_jump(op):
                    if i + 1 + off <= i:
                        backs += 1
            census["programs"][prog_name] = {
                "insns": len(sub),
                "exits": exits,
                "ja": shape["ja"],
                "cjmp": shape["cjmp"],
                "back_edges": backs,
                "atomic_dw": shape["atomic_dw"],
                "ldimm64": shape["ldimm64"],
                "helpers": {str(k): v for k, v in sorted(helpers.items())},
                "b2b": dict(sorted(b2b.items())),
            }
        # The path certificate rides the same walk (same sections,
        # same relocs, same decoder — one instrument, one ledger).
        cert = path_certificate(elf, funcs, reloc_by_sec, sym_by_idx, shndx_of, path.name)
        for prog_name, row in cert["programs"].items():
            census["programs"][prog_name]["cfg_cycles"] = row["cfg_cycles"]
            census["programs"][prog_name]["loop_bound"] = row["loop_bound"]
            census["programs"][prog_name]["path_bound"] = row["path_bound"]
        census["path_refusals"] = cert["refusals"]
        # night-frontier-Z34 (D37): the per-path helper bound — every
        # class priced over the same CFG, the same callees, the same
        # proven trips. A class pass that refuses where the instruction
        # pass did not is a structural refusal the measure cannot
        # cause: it is recorded, never swallowed.
        for cls in HELPER_CLASSES:
            ccert = path_certificate(
                elf, funcs, reloc_by_sec, sym_by_idx, shndx_of, path.name, helper_class=cls
            )
            for refusal in ccert["refusals"]:
                if refusal not in census["path_refusals"]:
                    census["path_refusals"].append(refusal)
            for prog_name, row in ccert["programs"].items():
                if prog_name in census["programs"]:
                    census["programs"][prog_name].setdefault("helper_bound", {})[cls] = row[
                        "path_bound"
                    ]
        census["unreached_cyclic"] = cert["unreached_cyclic"]
        return census


# ── the path certificate (night-frontier-Z32: the D31 reopen, closed) ──────


# Every helper the shipped bytes invoke, by id and kernel name (the
# aya-ebpf 0.3.0 bindings), each provably PLAIN — it may return or
# fail but never re-enters BPF code: no tail call (12), no callback
# (164 for_each_map_elem, 181 loop), no timer. A helper outside this
# set refuses the certificate by id until its semantics are reviewed.
PATH_PLAIN_HELPERS = {
    1: "map_lookup_elem",
    2: "map_update_elem",
    3: "map_delete_elem",
    26: "skb_load_bytes",
    46: "get_socket_cookie",
    49: "setsockopt",
    59: "sock_ops_cb_flags_set",
    79: "skb_cgroup_id",
    83: "skb_ancestor_cgroup_id",
    97: "skb_ecn_set_ce",
    107: "sk_storage_get",
    125: "ktime_get_boot_ns",
}

# night-frontier-Z34 (D37): the helper CLASSES the per-path helper
# bound prices — the expensive discrete events of a verdict, each a
# kernel function whose internal work the instruction certificate
# prices as ONE instruction. Every class is a tuple of helper ids
# from the plain allowlist above; the census prices each class's
# longest path on its own (a path with more map lookups may be
# shorter in instructions than the instruction bound's path), so
# every class bound is SOUND on every input and none is a joint
# maximum with another. The classes cover the whole allowlist: a
# helper the bytes newly invoke lands in a class or refuses here.
HELPER_CLASSES = {
    "map_lookup": (1,),
    "map_update": (2,),
    "map_delete": (3,),
    "packet_read": (26,),
    "socket_cookie": (46,),
    "setsockopt": (49,),
    "sock_ops_flags": (59,),
    "cgroup_id": (79, 83),
    "ecn_set_ce": (97,),
    "sk_storage": (107,),
    "clock": (125,),
}
assert {h for ids in HELPER_CLASSES.values() for h in ids} == set(PATH_PLAIN_HELPERS)


def body_cfg(ins, lo, hi):
    """One function body's own control flow over its section's decoded
    stream: the instruction nodes (a companion slot is never a node)
    and each node's successors — the JA target, both edges of a
    conditional jump, plain fallthrough otherwise (ldimm64 as one
    instruction, its companion skipped; a helper call as one) — with a
    b2b call as the ('call', imm) marker beside its continuation edge.
    The structural law, refused by name: a JA carrying a src nibble is
    the ISA's indirect goto, a spelling this certificate cannot read; a
    target leaving the body or landing on a companion slot is not code
    the verifier admits."""
    succ = {}
    refuses = []
    for i in range(lo, hi):
        if ins[i] is None:
            continue
        _, op, ds, off, imm = ins[i]
        if op == OP_EXIT:
            succ[i] = []
        elif op == OP_JA:
            if (ds >> 4) & 0xF:
                refuses.append(f"insn {i}: ja carries a src nibble (an indirect goto)")
            succ[i] = [i + 1 + off]
        elif is_cond_jump(op):
            succ[i] = [i + 1, i + 1 + off]
        elif op == OP_CALL:
            succ[i] = [("call", imm), i + 1] if ((ds >> 4) & 0xF) == CALL_SRC_B2B else [i + 1]
        else:
            succ[i] = [i + 2 if op == OP_LDIMM64 else i + 1]
        for t in succ[i]:
            if not isinstance(t, tuple) and not (lo <= t < hi and ins[t] is not None):
                refuses.append(
                    f"insn {i}: control leaves the body or lands on a companion slot ({t})"
                )
    return succ, refuses


def edges_only(succ):
    """The control edges alone (the call markers lifted out)."""
    return {i: [t for t in ss if not isinstance(t, tuple)] for i, ss in succ.items()}


def cyclic_sccs(nodes, succ):
    """Tarjan, iterative (a body may run thousands of insns deep): the
    strongly connected components that are cycles — size above one, or
    a self-loop. This is the TRUE loop census: a jump that merely
    points backward (a merged-epilogue goto to an earlier block that
    never comes back) closes no cycle and is not counted."""
    index, low, onstack, stack = {}, {}, set(), []
    counter, cycles = 0, []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        onstack.add(root)
        work = [(root, iter(succ[root]))]
        while work:
            v, it = work[-1]
            descended = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    onstack.add(w)
                    work.append((w, iter(succ[w])))
                    descended = True
                    break
                if w in onstack:
                    low[v] = min(low[v], index[w])
            if descended:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    onstack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1 or v in succ[v]:
                    cycles.append(comp)
    return cycles


def register_writers(edges_nodes, ins, lo, hi, reg):
    """Every instruction of the body that writes register reg: an
    ALU/ALU64/LDX/LD/LD_IMM64 destination, or an atomic fetch's source
    register (the two seats the ISA writes a general register from — a
    helper call clobbers r0-r5 only, a jump writes nothing)."""
    out = []
    for i in range(lo, hi):
        if ins[i] is None:
            continue
        _, op, ds, off, imm = ins[i]
        cls = op & 0x07
        if cls in (0x00, 0x01, 0x04, 0x07) and (ds & 0x0F) == reg:
            out.append(i)
        elif cls == 0x0B and (ds >> 4) == reg:
            out.append(i)
    return out


def dominators(entry, edges):
    """The iterative dominator sets over a cyclic graph (reverse
    postorder), restricted to the nodes reachable from entry."""
    order, seen = [], set()
    work = [(entry, iter(edges[entry]))]
    seen.add(entry)
    post = []
    while work:
        v, it = work[-1]
        descended = False
        for w in it:
            if w not in seen:
                seen.add(w)
                work.append((w, iter(edges[w])))
                descended = True
                break
        if descended:
            continue
        post.append(v)
        work.pop()
    order = list(reversed(post))
    dom = {entry: {entry}}
    preds = {v: set() for v in order}
    for v in order:
        for t in edges[v]:
            if t in preds:
                preds[t].add(v)
    changed = True
    while changed:
        changed = False
        for v in order:
            if v == entry:
                continue
            new = set.intersection(*[dom[p] for p in preds[v] if p in dom]) if preds[v] else set()
            new = new | {v}
            if new != dom.get(v):
                dom[v] = new
                changed = True
    return dom


def counted_cycle(comp, succ, ins, lo, hi, edges, entry):
    """The counted for-loop's trip count, READ FROM THE BYTES. The
    cycle has exactly one entry from outside (the head); exactly one
    conditional latch inside it returns to that head — the shape a
    bounded Rust for-loop compiles to — and its other side leaves
    the cycle. The latch compares a callee-saved counter against an
    immediate (continue while R != C, spelled `if R != C` taken to
    the head or `if R == C` taken to the exit — the two spellings
    the bytes below hold apart); inside the cycle exactly one
    instruction writes the counter — the increment by +-1, and it is
    the latch's only in-edge (every visit increments); the init is the
    one immediate move of the same register that reaches the entry
    with no other writer between it and the head, and it dominates
    the entry (the register is free for the rest of the body to
    reuse — only a writer BETWEEN the init and the entry voids the
    count); latch and increment are a 32-bit pair, the init a 32-bit-
    range immediate move. Then the back edge is taken C - R0 - 1
    times at most and the latch sees the bound exactly. Anything else
    refuses: a bound the bytes do not state is invented. Returns
    (trips, test, head) or (None, why)."""
    members = set(comp)
    # The back edge: the one conditional latch whose taken side
    # returns to the cycle's unique entry node (the head, defined by
    # the cycle's one in-edge from outside); its other side leaves.
    entries = {n for n in comp for u in edges if n in edges[u] and u not in members}
    if len(entries) != 1:
        return None, "the cycle has more than one entry"
    head = next(iter(entries))
    latches = [u for u in comp if is_cond_jump(ins[u][1]) for t in edges[u] if t == head]
    if len(latches) != 1:
        return None, "no single conditional latch jumps back to the cycle's entry"
    test = latches[0]
    _, op, ds, off, imm = ins[test]
    width = op & 0x07
    # night-frontier-Z35: the latch's two spellings. "Continue while
    # R != C" is stated either as `if R != C goto head` (the taken
    # side re-enters the cycle, the fallthrough leaves) or as its
    # De Morgan mirror `if R == C goto exit` (the taken side leaves,
    # the fallthrough is the head) — the compiler picks one by block
    # layout, and the Z35 bytes flipped the walk loop to the mirror.
    # One law, two spellings: each is held to its own opcode against
    # an immediate and to the side that must be the head, and the
    # trip count below reads both identically (every latch visit
    # follows an increment; the head is entered from the init's block
    # once and from the latch while R != C).
    fall, taken = edges[test][0], edges[test][1]
    if (op & 0x08) or (op & 0xF0) not in (0x50, 0x10):
        return None, "the latch is not `if R != C` or `if R == C` against an immediate"
    if (op & 0xF0) == 0x50 and taken != head:
        return None, "the `if R != C` latch's taken side is not the head"
    if (op & 0xF0) == 0x10 and fall != head:
        return None, "the `if R == C` latch's fallthrough is not the head"
    if any(t in members for t in edges[test] if t != head):
        return None, "the latch's other side stays inside the cycle"
    reg = ds & 0x0F
    if reg < 6:
        return None, "the counter is a call-clobbered register"
    writers = register_writers(succ, ins, lo, hi, reg)
    in_cycle = [i for i in writers if i in members]
    if len(in_cycle) != 1:
        return None, "the counter has no single writer inside the cycle"
    inc = in_cycle[0]
    # The register is free for the rest of the body to reuse — sound
    # as long as no other writer sits on any path to the cycle's
    # entry: backward reachability from the head over the body.
    to_head, stack = set(), [head]
    rev = {i: [] for i in edges}
    for u, ss in edges.items():
        for t in ss:
            rev[t].append(u)
    while stack:
        v = stack.pop()
        for u in rev[v]:
            if u not in to_head:
                to_head.add(u)
                stack.append(u)

    # The init: the immediate move that reaches the entry with no
    # writer between it and the head — a writer before it is killed
    # by it, a writer after the loop cannot reach the head; only a
    # writer the init can reach that can also reach the head lies in
    # between and voids the trip count. Exactly one such move exists
    # (a later one would sit between an earlier one and the head).
    def reach(src):
        seen, stack = set(), [src]
        while stack:
            v = stack.pop()
            for t in edges[v]:
                if t not in seen:
                    seen.add(t)
                    stack.append(t)
        return seen

    movers = [
        i
        for i in writers
        if i != inc and (ins[i][1] & 0xF0) == 0xB0 and (ins[i][1] & 0x08) == 0 and i in to_head
    ]
    inits = [
        i
        for i in movers
        if not [w for w in writers if w not in (inc, i) and w in reach(i) and w in to_head]
    ]
    if len(inits) != 1:
        return None, "no single immediate move reaches the cycle's entry unobstructed"
    init = inits[0]
    dom = dominators(entry, edges)
    if init not in dom[head]:
        return None, "the init does not dominate the entry into the cycle"
    # The latch's only in-edge is the increment: every visit increments.
    if {u for u in edges if test in edges[u]} != {inc}:
        return None, "the latch has an in-edge that skips the increment"
    w_op = ins[inc][1]
    if (w_op & 0x07) not in (0x04, 0x07) or (w_op & 0x08) or (w_op & 0xF0) not in (0x00, 0x80):
        return None, "the increment is not an immediate add/sub"
    k = ins[inc][4] * (1 if (w_op & 0xF0) == 0x00 else -1)
    if abs(k) != 1:
        return None, "the increment is not +-1"
    i_op = ins[init][1]
    if width != 0x06 or (w_op & 0x07) != 0x04:
        return None, "the latch and increment are not a 32-bit pair"
    # The init may be 32-bit or 64-bit (a 64-bit zero extends to the
    # same 32-bit view); its value must sit in the 32-bit range for the
    # latch to read it whole.
    if (i_op & 0x07) not in (0x04, 0x07) or not (0 <= ins[init][4] <= 0xFFFFFFFF):
        return None, "the init is not a 32-bit-range immediate move"
    if set(t for t in succ[inc]) and any(t != test for t in succ[inc]):
        return None, "the increment's successor is not the latch"
    r0, bound = ins[init][4], imm
    trips = (bound - r0) * (1 if k > 0 else -1)
    if trips < 1 or not (0 <= r0 < bound < 0x80000000):
        return None, "the bound does not sit above the init"
    return (trips, test, head), None


def price_body(succ, calls, callee_cost, ins, lo, hi, weight=None):
    """The longest path, in instructions, from every node to the body's
    exit — exact over a DAG the caller proved acyclic: a b2b call is
    one instruction plus the callee's own longest run (every exit of a
    callee returns to the same site, so the max over the callee's
    paths is the price); a helper call is one instruction; ldimm64 is
    one. A counted cycle (counted_cycle's shape) rides at its proven
    trip count: the latch gains (T-1) extra iterations, each the
    longest path from the back edge's head to the latch. Evaluated in
    reverse topological order (Kahn), never by recursion — a DAG may
    legally point backward thousands of insns. None when a callee is
    unpriced or a cycle the bytes do not count — a bound over what the
    bytes do not state is invented.

    night-frontier-Z34: `weight` re-prices the same CFG under another
    measure — a function of the instruction slot answering the slot's
    own base cost (one for every instruction by default). The helper
    bound passes a weight that answers one for a helper call of the
    priced class and zero otherwise, so the longest path under that
    measure is the most helpers of the class any input can execute;
    the callee's cost is the callee's own measure, the loop's trips
    ride the same proven count, and the latch's own weight enters the
    per-iteration run exactly where the instruction measure's one
    does."""
    edges = edges_only(succ)
    comp = cyclic_sccs(list(succ), edges)
    if len(comp) > 1:
        return None, "more than one cycle in the body"
    shape = None
    if comp:
        shape, why = counted_cycle(comp[0], succ, ins, lo, hi, edges, lo)
        if shape is None:
            return None, why
    back = (shape[1], shape[2]) if shape else None
    cut = {i: [t for t in edges[i] if (i, t) != back] for i in edges}
    indeg = {i: 0 for i in cut}
    for ss in cut.values():
        for t in ss:
            indeg[t] += 1
    queue = [i for i in cut if indeg[i] == 0]
    order = []
    while queue:
        v = queue.pop()
        order.append(v)
        for t in cut[v]:
            indeg[t] -= 1
            if indeg[t] == 0:
                queue.append(t)
    if len(order) != len(cut):
        return None, "a cycle the recognizer did not lift"

    w = weight if weight is not None else (lambda _i: 1)

    def price(extra):
        out = {}
        for i in reversed(order):
            cost = 0
            if i in calls:
                cost = callee_cost(calls[i])
                if cost is None:
                    return None
            if not succ[i]:
                out[i] = w(i) + cost
            else:
                out[i] = (
                    w(i)
                    + cost
                    + max(out[t] for t in cut[i])
                    + (extra if back and i == back[0] else 0)
                )
        return out

    once = price(0)
    if once is None:
        return None, None
    if not shape:
        return once, (0, None, None)
    trips, test, head = shape
    per_iter = once[head] - once[test] + w(test)
    final = price((trips - 1) * per_iter)
    return final, (trips, test, head)


def path_certificate(elf, funcs, reloc_by_sec, sym_by_idx, shndx_of, obj_name, helper_class=None):
    """The D31 prize, closed on the bytes as they ship: per program the
    TRUE cycle census of every function its calls reach and the
    longest path from the entry to the exit over the walks the proven
    trips allow — the per-path instruction bound the shipped bytes
    themselves state. Three laws, each refused by name: the call graph
    is acyclic (recursion is a cycle the inlining cannot unfold),
    every reached body is a DAG or the one counted for-loop whose
    trip count counted_cycle reads from the bytes (Tarjan over the
    real edges — not the backward-jump count the first refusal read
    as loops), and every helper is plain (the allowlist above). The
    cyclic callees no program reaches are named as unreached, never
    silently ignored."""
    sec_by_idx = {i: n for n, i in shndx_of.items()}
    decoded, bodies = {}, {}
    for sec_idx, rows in funcs.items():
        if sec_idx not in decoded:
            # The decoder's records re-indexed to their slots: the
            # certificate walks by slot, companion slots as None.
            rows_dec = dis(elf.get_section_by_name(sec_by_idx[sec_idx]).data())
            decoded[sec_idx] = [None] * (
                len(elf.get_section_by_name(sec_by_idx[sec_idx]).data()) // 8
            )
            for rec in rows_dec:
                decoded[sec_idx][rec[0]] = rec
        for name, val, size in rows:
            bodies[name] = (sec_idx, val // 8, (val + size) // 8)
    text_rows = funcs.get(shndx_of.get(".text"), ())

    def resolve(sec_idx, i):
        """A b2b call site's callee name (the census's own rules)."""
        r = reloc_by_sec.get(sec_by_idx[sec_idx], {}).get(i * 8)
        if r is None:
            return None
        sym = sym_by_idx[r["r_info_sym"]]
        if sym.name and sym["st_info"]["type"] == "STT_FUNC":
            return canon_callee(sym.name)
        target_off = (decoded[sec_idx][i][4] + 1) * 8  # the addend rule lands in .text
        return next((name for name, val, size in text_rows if val == target_off), None)

    # night-frontier-Z34: the measure. None prices instructions (the
    # D35 certificate verbatim); a class name prices the helpers of
    # that class — the slot's base cost is one for a helper call of
    # the class and zero for everything else.
    class_ids = HELPER_CLASSES[helper_class] if helper_class else None

    def measure(sec_idx):
        if class_ids is None:
            return None
        rows = decoded[sec_idx]

        def w(i):
            rec = rows[i]
            if (
                rec is not None
                and rec[1] == OP_CALL
                and (rec[2] >> 4) & 0xF == CALL_SRC_HELPER
                and rec[4] in class_ids
            ):
                return 1
            return 0

        return w

    info_cache = {}

    def body_info(name):
        """(succ, calls, cycles, refuses) memoized per function."""
        if name not in info_cache:
            sec_idx, lo, hi = bodies[name]
            succ, refuses = body_cfg(decoded[sec_idx], lo, hi)
            calls = {}
            for i, ss in succ.items():
                if any(isinstance(t, tuple) for t in ss):
                    calls[i] = resolve(sec_idx, i)
                    if calls[i] not in bodies:
                        refuses.append(f"insn {i}: the b2b call resolves to no known function")
            cycles = cyclic_sccs(list(succ), edges_only(succ))
            info_cache[name] = (succ, calls, cycles, refuses)
        return info_cache[name]

    def helper_ids(name):
        sec_idx, lo, hi = bodies[name]
        return {
            ins[4]
            for ins in decoded[sec_idx][lo:hi]
            if ins is not None and ins[1] == OP_CALL and (ins[2] >> 4) & 0xF == CALL_SRC_HELPER
        }

    def reached(name, seen):
        """The function's transitive callee set, itself included."""
        seen.add(name)
        for callee in body_info(name)[1].values():
            if callee in bodies and callee not in seen:
                reached(callee, seen)
        return seen

    priced = {}
    refusals = []

    def entry_cost(name, stack):
        """The body's entry-to-exit longest path; None when refused."""
        if name in priced:
            return priced[name]
        succ, calls, cycles, refuses = body_info(name)
        if refuses or len(cycles) > 1:
            refusals.extend(f"{name}: {r}" for r in refuses)
            if len(cycles) > 1:
                refusals.append(f"{name}: {len(cycles)} true cycles in the body")
            priced[name] = None
        elif name in stack:
            refusals.append(f"{name}: recursion through {' -> '.join(stack + [name])}")
            priced[name] = None
        else:

            def callee_cost(callee):
                priced_callee = entry_cost(callee, stack + [name])
                if priced_callee is None:
                    if callee in bodies:
                        refusals.append(f"{name}: callee {callee} cannot be priced")
                    return None
                return priced_callee[0]

            sec_idx, lo, hi = bodies[name]
            lp, verdict = price_body(
                succ, calls, callee_cost, decoded[sec_idx], lo, hi, measure(sec_idx)
            )
            if lp is None:
                refusals.append(f"{name}: {verdict}")
            priced[name] = None if lp is None else (lp[lo], verdict[0])
        return priced[name]

    out = {"programs": {}, "refusals": refusals, "unreached_cyclic": []}
    reached_any = set()
    for prog_name, _sec in PROGRAMS.get(obj_name, ()):
        if prog_name not in bodies:
            continue
        seen = reached(prog_name, set())
        reached_any |= seen
        for member in sorted(seen):
            for hid in sorted(helper_ids(member)):
                if hid not in PATH_PLAIN_HELPERS:
                    refusals.append(f"{member}: helper {hid} is outside the plain allowlist")
        verdict = entry_cost(prog_name, [])
        if verdict is not None and any(r.startswith(prog_name + ":") for r in refusals):
            verdict = None
        out["programs"][prog_name] = {
            "cfg_cycles": sum(len(body_info(n)[2]) for n in seen),
            "loop_bound": verdict[1] if verdict else None,
            "path_bound": verdict[0] if verdict else None,
        }
    for name in bodies:
        if name not in reached_any and body_info(name)[2]:
            out["unreached_cyclic"].append(name)
    out["unreached_cyclic"].sort()
    return out


def census_all() -> dict:
    out = {}
    for path in OBJECTS:
        out[path.name] = walk_object(path)
    return out


# ── the reconciliation and the publication lock ──────────────────────────


def atomic_reconciliation(census: dict) -> list:
    """The Z18 meet-at-a-number law: this census's per-section
    atomic-DW counts must equal the committed atomic shape's own
    populations (atomic_add + cmpxchg + fetch_add + xchg per
    section), object for object, section for section."""
    errors = []
    shape = json.loads(ATOMIC_SHAPE_PATH.read_text(encoding="utf-8"))
    for obj, rows in shape["objects"].items():
        for sec, counts in rows["sections"].items():
            pinned = sum(counts.values())
            mine = 0
            for prog_name, prog_sec in PROGRAMS.get(obj, ()):
                if prog_sec == sec:
                    mine += census[obj]["programs"][prog_name]["atomic_dw"]
            if sec == ".text":
                # The .text callees' own atomics ride the callee masses'
                # sections, not the program census — the Z18 shape counts
                # .text separately and so does the reconciliation.
                continue
            if mine != pinned:
                errors.append(
                    f"{obj} {sec}: this census counts {mine} atomic DW insns, "
                    f"the Z18 shape pins {pinned}"
                )
    return errors


def consts_publication(census: dict) -> list:
    """The three-way lock's text side: ALL eighteen committed Rust
    constants the binary publishes must equal the object-derived
    census, program for program, field for field (a drifted
    back_edges constant is as much a lie as a drifted mass, and a
    drifted path_bound is a lie about the worst case — the lock
    holds the whole block, never the mass alone)."""
    errors = []
    text = CONSTS_PATH.read_text(encoding="utf-8")
    fields = {
        "INSNS": "insns",
        "EXITS": "exits",
        "BACK_EDGES": "back_edges",
        "ATOMIC_DW": "atomic_dw",
        "HELPER_CALLS": "helper_calls",
        "B2B_CALLS": "b2b_calls",
        "CFG_CYCLES": "cfg_cycles",
        "LOOP_BOUND": "loop_bound",
        "PATH_BOUND": "path_bound",
    }
    for prog_upper in ("ENFORCE_DL", "ENFORCE_UL"):
        row = census["zyntralium-limiter.o"]["programs"][prog_upper.lower()]
        got = dict(row)
        got["helper_calls"] = sum(v for v in row["helpers"].values())
        got["b2b_calls"] = sum(v for v in row["b2b"].values())
        for suffix, field in fields.items():
            m = re.search(rf"{prog_upper}_{suffix}: u64 = (\d+);", text)
            if not m:
                errors.append(f"verdict_bound.rs: {prog_upper}_{suffix} constant missing")
                continue
            if int(m.group(1)) != got[field]:
                errors.append(
                    f"{prog_upper}_{suffix} publishes {m.group(1)}, the object carries {got[field]}"
                )
        # night-frontier-Z34: the per-class helper bounds, the same
        # lock (a drifted class bound is a lie about the expensive
        # events exactly as a drifted path bound is about the mass).
        for cls in HELPER_CLASSES:
            m = re.search(rf"{prog_upper}_BOUND_{cls.upper()}: u64 = (\d+);", text)
            if not m:
                errors.append(
                    f"verdict_bound.rs: {prog_upper}_BOUND_{cls.upper()} constant missing"
                )
                continue
            if int(m.group(1)) != row["helper_bound"][cls]:
                errors.append(
                    f"{prog_upper}_BOUND_{cls.upper()} publishes {m.group(1)}, "
                    f"the object carries {row['helper_bound'][cls]}"
                )
    return errors


def walk_multiplier(census: dict) -> dict:
    """The decomposition (the D7 tie): the verifier's own price
    divided by the static mass — the walk-room metric, recomputed
    from the committed budget ledger every run, printed, never
    pinned (a derived number whose source ledgers both gate
    themselves)."""
    out = {}
    try:
        budget = json.loads(BUDGET_LEDGER_PATH.read_text(encoding="utf-8"))
        rows = budget["envelopes"]["head"]["rows"]
        for prog in ("enforce_dl", "enforce_ul"):
            static = census["zyntralium-limiter.o"]["programs"][prog]["insns"]
            priced = rows[prog]["budget"]
            out[prog] = round(priced / static, 2)
    except (OSError, ValueError, KeyError) as e:
        out["error"] = f"the budget ledger is unreadable ({e}) — the multiplier prints as absent"
    return out


# ── the comparator ──────────────────────────────────────────────────────


def diff_rows(census: dict, ledger: dict) -> list:
    """The growth law's red rows: any drift between the object walk
    and the committed ledger, named field for field."""
    errors = []
    lc = ledger.get("census", {})
    for obj, rows in lc.items():
        mine = census.get(obj)
        if mine is None:
            errors.append(f"the ledger names {obj}, the tree carries no such object")
            continue
        for prog, pinned in rows.get("programs", {}).items():
            got = mine["programs"].get(prog)
            if got is None:
                errors.append(f"{obj}: the ledger names program {prog}, the object does not")
                continue
            for field, pv in pinned.items():
                if field == "helpers":
                    if got["helpers"] != {str(k): v for k, v in pv.items()}:
                        errors.append(
                            f"{obj}/{prog}.helpers: the object answers "
                            f"{got['helpers']}, the ledger pins {pv}"
                        )
                elif field == "b2b":
                    if got["b2b"] != pv:
                        errors.append(
                            f"{obj}/{prog}.b2b: the object answers {got['b2b']}, "
                            f"the ledger pins {pv}"
                        )
                elif got.get(field) != pv:
                    errors.append(
                        f"{obj}/{prog}.{field}: the object answers {got.get(field)}, "
                        f"the ledger pins {pv}"
                    )
        for callee, pinned in rows.get("callees", {}).items():
            got = mine["callees"].get(callee)
            if got is None:
                errors.append(f"{obj}: the ledger names callee {callee}, the object does not")
            elif got["insns"] != pinned.get("insns"):
                errors.append(
                    f"{obj}/{callee}.insns: the object answers {got['insns']}, "
                    f"the ledger pins {pinned.get('insns')}"
                )
        # The completeness direction: an object-grown program or callee
        # the ledger never pinned is a review event, never a silent pass.
        for prog in mine["programs"]:
            if prog not in rows.get("programs", {}):
                errors.append(f"{obj}: program {prog} carries no ledger row")
        for callee in mine["callees"]:
            if callee not in rows.get("callees", {}):
                errors.append(f"{obj}: callee {callee} carries no ledger row")
    return errors


# ── the live publication check ──────────────────────────────────────────


def live_publication(census: dict, binary: str) -> int:
    """The --live row: the INSTALLED binary's status document carries
    the verdict_bound block, and its figures equal the object walk —
    the bytes the estate ships are the bytes the binary names. Since
    night-frontier-Z34 the walk includes the per-class helper bound."""
    proc = subprocess.run(
        [binary, "status", "--print-json"], capture_output=True, text=True, timeout=60
    )
    if proc.returncode != 0:
        fail(f"status --print-json failed on the live leg: {proc.stderr.strip()[:200]}")
        return 1
    try:
        doc = json.loads(proc.stdout)
    except ValueError as e:
        fail(f"the status document is not JSON: {e}")
        return 1
    if not isinstance(doc.get("limits"), list):
        fail(
            "the status document is the ERROR shape (no limits array) - "
            "the live row must read a live report, never a stale-pin error"
        )
        return 1
    block = doc.get("verdict_bound")
    if not isinstance(block, dict):
        fail("the status document carries no verdict_bound block — the publication is missing")
        return 1
    errors = []
    for prog in ("enforce_dl", "enforce_ul"):
        row = block.get(prog)
        want = census["zyntralium-limiter.o"]["programs"][prog]
        if not isinstance(row, dict):
            errors.append(f"verdict_bound.{prog} is missing")
            continue
        for field in ("insns", "cfg_cycles", "loop_bound", "path_bound", "helper_bound"):
            if row.get(field) != want.get(field):
                errors.append(
                    f"verdict_bound.{prog}.{field} publishes {row.get(field)}, "
                    f"the object carries {want.get(field)}"
                )
    if errors:
        for e in errors:
            fail(e)
        return 1
    info(
        "the live binary publishes its own static mass, path bound, and helper bound "
        f"(dl {block['enforce_dl']['insns']} insns, path bound {block['enforce_dl']['path_bound']}, "
        f"map lookups at most {block['enforce_dl']['helper_bound']['map_lookup']}; "
        f"ul {block['enforce_ul']['insns']} insns, path bound {block['enforce_ul']['path_bound']}, "
        f"map lookups at most {block['enforce_ul']['helper_bound']['map_lookup']}) "
        "— equal to the object walk"
    )
    return 0


# ── the self-test red team ───────────────────────────────────────────────


def self_test() -> int:
    """Rootless and dependency-free (ci.yml's self-test row): the
    decoder's hand vectors (the ISA's own edges), the addend rule's
    vector, the comparator's negative probes (a mutated row must
    redden; a missing row must redden), and the path certificate's
    red team (night-frontier-Z32) — the sound shapes priced by hand,
    every broken loop shape refused by name, the pricer against a
    brute-force search over random DAGs."""
    # LD_IMM64 companion skipping: five packed slots where the first
    # is a double-wide load leave FOUR records (the companion slot
    # is never a record — the index walk the verifier itself rides).
    stream = b"".join(
        struct.pack("<BBhi", op, 0, off, imm)
        for (op, off, imm) in (
            (OP_LDIMM64, 0, 0),
            (OP_JA, 1, 0),
            (OP_EXIT, 0, 0),
            (0x15, -1, 0),  # jeq64 backward
            (OP_ATOMIC_DW, 0, 0),
        )
    )
    recs = dis(stream)
    if len(recs) != 4:
        print(f"FAIL: the decoder answered {len(recs)} records for the ldimm64-companion vector")
        return 1
    if recs[0][0] != 0 or recs[1][0] != 2 or recs[3][0] != 4:
        print("FAIL: the decoder's indices skipped a slot they should not")
        return 1
    if not is_cond_jump(0x15) or is_cond_jump(0x05):
        print("FAIL: the conditional-jump classifier is wrong")
        return 1
    # The addend rule: imm -> .text byte offset.
    if (1146 + 1) * 8 != 9176:
        print("FAIL: the addend vector drifted")
        return 1
    # The canonicalizer.
    if canon_callee("_RNv...15enforce_helpers11hist_record") != "hist_record":
        print("FAIL: the callee canonicalizer missed the mangled rust form")
        return 1
    if canon_callee("memset") != "memset":
        print("FAIL: the builtin names must survive whole")
        return 1
    # The comparator's negative probes over a synthetic census.
    mine = {
        "zyntralium-limiter.o": {
            "programs": {"enforce_dl": {"insns": 10}},
            "callees": {},
        }
    }
    for bad_ledger in (
        {
            "census": {
                "zyntralium-limiter.o": {"programs": {"enforce_dl": {"insns": 9}}, "callees": {}}
            }
        },
        {"census": {"zyntralium-limiter.o": {"programs": {}, "callees": {}}}},
    ):
        rows = diff_rows(mine, bad_ledger)
        if not rows:
            print("FAIL: the comparator passed a mutated ledger — it is decorative")
            return 1
    good = diff_rows(
        mine,
        {
            "census": {
                "zyntralium-limiter.o": {"programs": {"enforce_dl": {"insns": 10}}, "callees": {}}
            }
        },
    )
    if good:
        print(f"FAIL: the comparator reddened a clean census: {good}")
        return 1

    # The path certificate's red team (night-frontier-Z32), over
    # synthetic streams: the CFG reader's edges and refusals, the true
    # cycle census, the counted-loop recognizer's teeth, and the
    # pricer's exactness against a brute-force path enumeration.
    def view(*insns):
        """A slot-aligned stream: tuples (op, ds, off, imm); the
        ldimm64 companion slot lands as None."""
        out, i = [], 0
        for op, ds, off, imm in insns:
            out.append((i, op, ds, off, imm))
            i += 1
            if op == OP_LDIMM64:
                out.append(None)
                i += 1
        return out

    def expect(cond, msg):
        if not cond:
            print(f"FAIL: {msg}")
            return 1
        return 0

    bad = 0

    # The fixture builders, named by the ISA's own mnemonics.
    def MOV(dst, imm):
        return (0xB7, dst, 0, imm)

    def JEQ(dst, off):
        return (0x15, dst, off, 0)

    def JA(off):
        return (OP_JA, 0, off, 0)

    def JNE32(dst, off, imm):
        return (0x56, dst, off, imm)

    EXIT = (OP_EXIT, 0, 0, 0)
    # straight line: three insns, bound three.
    v = view(MOV(0, 1), MOV(1, 2), EXIT)
    succ, ref = body_cfg(v, 0, 3)
    bad += expect(not ref and succ == {0: [1], 1: [2], 2: []}, "straight-line CFG")
    bad += expect(price_body(succ, {}, None, v, 0, 3)[0][0] == 3, "straight-line bound")
    # the diamond: the longer arm wins.
    v = view(JEQ(0, 2), MOV(1, 1), EXIT, MOV(2, 1), MOV(3, 1), EXIT)
    succ, ref = body_cfg(v, 0, 6)
    lp, shape = price_body(succ, {}, None, v, 0, 6)
    bad += expect(not ref and lp[0] == 4 and shape[0] == 0, "diamond bound and no loop")
    # a backward goto to an exit is no cycle: the merged-epilogue shape.
    v = view(MOV(0, 1), EXIT, MOV(1, 1), JA(-3))
    succ, ref = body_cfg(v, 0, 4)
    edges = edges_only(succ)
    bad += expect(not ref and edges[3] == [1], "the goto points backward")
    bad += expect(not cyclic_sccs(list(succ), edges), "a backward goto closes no cycle")
    # the counted for-loop: init, ja to head, body, increment, latch.
    v = view(
        (0xB4, 0x06, 0, 0), JA(0), MOV(0, 1), MOV(1, 1), (0x04, 0x06, 0, 1), JNE32(6, -4, 32), EXIT
    )
    succ, ref = body_cfg(v, 0, 7)
    edges = edges_only(succ)
    comp = cyclic_sccs(list(succ), edges)
    bad += expect(
        not ref and len(comp) == 1 and sorted(comp[0]) == [2, 3, 4, 5],
        "the counted loop is one cycle",
    )
    shape, why = counted_cycle(comp[0], succ, v, 0, 7, edges, 0)
    bad += expect(shape == (32, 5, 2), f"the trip count reads as 32 from the bytes ({why})")
    lp, shape = price_body(succ, {}, None, v, 0, 7)
    bad += expect(
        lp and lp[0] == 2 + 32 * 4 + 1 and shape[0] == 32,
        "the loop prices at 131 (two in, 32 trips of four, one out)",
    )
    # night-frontier-Z35: the latch's De Morgan mirror — `if R == C
    # goto exit` with the fallthrough into the head, the increment
    # and the latch placed before the head, the preheader entering
    # the head directly (the first test peeled: 0 != 32 is static).
    # The same law, so the same 32 trips and the same price law.
    v = view(
        (0xB4, 0x06, 0, 0),
        JA(2),
        (0x04, 0x06, 0, 1),
        (0x16, 0x06, 3, 32),
        MOV(0, 1),
        MOV(1, 1),
        JA(-5),
        EXIT,
    )
    succ, ref = body_cfg(v, 0, 8)
    edges = edges_only(succ)
    comp = cyclic_sccs(list(succ), edges)
    bad += expect(
        not ref and len(comp) == 1 and sorted(comp[0]) == [2, 3, 4, 5, 6],
        "the mirrored loop is one cycle",
    )
    shape, why = counted_cycle(comp[0], succ, v, 0, 8, edges, 0)
    bad += expect(shape == (32, 3, 4), f"the mirrored latch reads the same 32 trips ({why})")
    lp, shape = price_body(succ, {}, None, v, 0, 8)
    bad += expect(
        lp and lp[0] == 2 + 32 * 5 + 1 and shape[0] == 32,
        "the mirrored loop prices at 163 (two in, 32 trips of five, one out)",
    )
    # the mirror's teeth: the two wrong spellings refuse by name —
    # `if R != C` taken OUT (one trip, not 32) and `if R == C` taken
    # BACK (the fallthrough leaves at once).
    v = view(
        (0xB4, 0x06, 0, 0), JA(2), (0x04, 0x06, 0, 1), JNE32(6, 2, 32), MOV(0, 1), JA(-4), EXIT
    )
    succ, _ = body_cfg(v, 0, 7)
    edges = edges_only(succ)
    shape, why = counted_cycle(cyclic_sccs(list(succ), edges)[0], succ, v, 0, 7, edges, 0)
    bad += expect(
        shape is None and "taken side is not the head" in why, f"JNE taken out refuses ({why})"
    )
    v = view(
        (0xB4, 0x06, 0, 0),
        JA(3),
        (0x04, 0x06, 0, 1),
        (0x16, 0x06, 1, 32),
        EXIT,
        MOV(0, 1),
        MOV(1, 1),
        JA(-6),
        EXIT,
    )
    succ, _ = body_cfg(v, 0, 9)
    edges = edges_only(succ)
    shape, why = counted_cycle(cyclic_sccs(list(succ), edges)[0], succ, v, 0, 9, edges, 0)
    bad += expect(
        shape is None and "fallthrough is not the head" in why, f"JEQ taken back refuses ({why})"
    )
    # the recognizer's teeth: every broken shape refuses by name.
    broken = {
        "increment by two": view(
            (0xB4, 0x06, 0, 0),
            JA(0),
            MOV(0, 1),
            MOV(1, 1),
            (0x04, 0x06, 0, 2),
            JNE32(6, -4, 32),
            EXIT,
        ),
        "no init on the path": view(
            MOV(7, 0), JA(0), MOV(0, 1), MOV(1, 1), (0x04, 0x06, 0, 1), JNE32(6, -4, 32), EXIT
        ),
        "a load between init and entry": view(
            (0xB4, 0x06, 0, 0),
            (0x79, 0x06, 0, 0),
            JA(0),
            MOV(0, 1),
            MOV(1, 1),
            (0x04, 0x06, 0, 1),
            JNE32(6, -4, 32),
            EXIT,
        ),
        "latch against a register": view(
            (0xB4, 0x06, 0, 0),
            JA(0),
            MOV(0, 1),
            MOV(1, 1),
            (0x04, 0x06, 0, 1),
            (0x5E, 0x76, -4, 0),
            EXIT,
        ),
        "bound below the init": view(
            (0xB4, 0x06, 0, 40),
            JA(0),
            MOV(0, 1),
            MOV(1, 1),
            (0x04, 0x06, 0, 1),
            JNE32(6, -4, 32),
            EXIT,
        ),
    }
    for label, v in broken.items():
        succ, _ = body_cfg(v, 0, len(v))
        edges = edges_only(succ)
        comp = cyclic_sccs(list(succ), edges)
        shape, why = counted_cycle(comp[0], succ, v, 0, len(v), edges, 0)
        bad += expect(shape is None, f"{label} must refuse ({why})")
        lp, _ = price_body(succ, {}, None, v, 0, len(v))
        bad += expect(lp is None, f"{label} must leave the body unpriced")
    # a later immediate move on the path IS the init: the counter
    # starts where the last unobstructed move left it (trips 32 - 9).
    v = view(
        (0xB4, 0x06, 0, 0),
        MOV(6, 9),
        JA(0),
        MOV(0, 1),
        MOV(1, 1),
        (0x04, 0x06, 0, 1),
        JNE32(6, -4, 32),
        EXIT,
    )
    succ, ref = body_cfg(v, 0, 8)
    edges = edges_only(succ)
    shape, why = counted_cycle(cyclic_sccs(list(succ), edges)[0], succ, v, 0, 8, edges, 0)
    bad += expect(shape == (23, 6, 3), f"the last unobstructed move is the init ({why})")
    # the ISA refusals: an indirect ja, a target on a companion slot,
    # a target past the end.
    for label, v, hi in (
        ("indirect ja", view((OP_JA, 0x10, 0, 0), EXIT), 2),
        ("target on a companion slot", view((OP_LDIMM64, 0, 0, 0), EXIT, JA(-3)), 4),
        ("target past the end", view(JA(1)), 1),
    ):
        _, ref = body_cfg(v, 0, hi)
        bad += expect(bool(ref), f"{label} must refuse")
    # the pricer prices a b2b call as one plus the callee's run, a
    # helper call as one.
    v = view((OP_CALL, 0x10, 0, 0), EXIT)
    succ, ref = body_cfg(v, 0, 2)
    lp, _ = price_body(succ, {0: "callee"}, lambda c: 2, v, 0, 2)
    bad += expect(not ref and lp and lp[0] == 4, "a b2b call inlines the callee's price")
    v = view((OP_CALL, 0x00, 0, 1), EXIT)
    succ, ref = body_cfg(v, 0, 2)
    lp, _ = price_body(succ, {}, None, v, 0, 2)
    bad += expect(not ref and lp and lp[0] == 2, "a helper call is one instruction")
    # The pricer against brute force: random forward-edge DAGs, every
    # path enumerated by DFS, the longest compared to the pricer.
    import random

    rng = random.Random(32)
    for trial in range(25):
        n = rng.randint(2, 14)
        insns = []
        for i in range(n):
            if i == n - 1 or rng.random() < 0.15:
                insns.append(EXIT)
            elif rng.random() < 0.4:
                span = n - 1 - i
                insns.append(JEQ(0, rng.randint(1, max(1, span - 1)) if span > 1 else 0))
            else:
                insns.append(MOV(0, 1))
        v = view(*insns)
        succ, ref = body_cfg(v, 0, n)
        if ref:
            continue
        lp, _ = price_body(succ, {}, None, v, 0, n)
        best, stack = 0, [(0, 1)]
        while stack:
            node, length = stack.pop()
            best = max(best, length)
            stack.extend((t, length + 1) for t in edges_only(succ)[node])
        if lp[0] != best:
            bad += expect(False, f"trial {trial}: the pricer answers {lp[0]}, brute force {best}")
            break

    # night-frontier-Z34 (D37): the helper measure's red team. A
    # helper call is (OP_CALL, src = helper, imm = id); the class
    # weight answers one for a helper of the priced class, zero else.
    def CALL(imm):
        return (OP_CALL, 0, 0, imm)

    def class_weight(rows, ids):
        def w(i):
            rec = rows[i]
            return 1 if rec is not None and rec[1] == OP_CALL and rec[4] in ids else 0

        return w

    # The class bound is its OWN longest path: the arm with the helper
    # is the shorter arm in instructions, so the instruction bound
    # takes the other arm while the helper bound takes the helper's
    # arm — the two measures never substitute for each other.
    v = view(JEQ(0, 2), CALL(1), EXIT, MOV(1, 1), MOV(2, 1), MOV(3, 1), EXIT)
    succ, ref = body_cfg(v, 0, 7)
    lp, _ = price_body(succ, {}, None, v, 0, 7)
    bad += expect(not ref and lp[0] == 5, "the instruction bound takes the longer arm")
    lp_c, _ = price_body(succ, {}, None, v, 0, 7, class_weight(v, (1,)))
    bad += expect(lp_c[0] == 1, "the helper bound takes the helper's arm (one lookup)")
    lp_z, _ = price_body(succ, {}, None, v, 0, 7, class_weight(v, (125,)))
    bad += expect(lp_z[0] == 0, "a class the body never calls prices at zero")
    # Two classes on the two arms: each class bound names its own arm.
    v = view(JEQ(0, 3), CALL(1), CALL(1), EXIT, CALL(125), EXIT)
    succ, ref = body_cfg(v, 0, 6)
    bad += expect(not ref and succ[0] == [1, 4], "the two-class diamond reads")
    bad += expect(
        price_body(succ, {}, None, v, 0, 6, class_weight(v, (1,)))[0][0] == 2,
        "the lookup class takes its own arm (two)",
    )
    bad += expect(
        price_body(succ, {}, None, v, 0, 6, class_weight(v, (125,)))[0][0] == 1,
        "the clock class takes its own arm (one)",
    )
    # The counted loop: a helper in the body rides the proven trips —
    # the measure is one lookup per trip, thirty-two trips.
    v = view(
        (0xB4, 0x06, 0, 0),
        JA(0),
        CALL(1),
        MOV(1, 1),
        (0x04, 0x06, 0, 1),
        JNE32(6, -4, 32),
        EXIT,
    )
    succ, ref = body_cfg(v, 0, 7)
    lp_c, shape = price_body(succ, {}, None, v, 0, 7, class_weight(v, (1,)))
    bad += expect(not ref and lp_c[0] == 32 and shape[0] == 32, "one lookup per trip, 32 trips")
    # A callee's helpers count at every site it is inlined: one helper
    # in the callee, two call sites — the measure prices the callee
    # twice, exactly as the instruction measure prices its mass twice.
    v = view(MOV(0, 1), MOV(1, 1), EXIT)
    succ = {0: [1], 1: [2], 2: []}
    lp_c, _ = price_body(
        succ, {0: "callee", 1: "callee"}, lambda c: 1, v, 0, 3, class_weight(v, (1,))
    )
    bad += expect(lp_c[0] == 2, "a callee's helper counts at every inlined site")
    # The class census covers the whole plain allowlist (a helper
    # outside every class would price at zero on every path — a
    # silent lie the assertion refuses).
    bad += expect(
        {h for ids in HELPER_CLASSES.values() for h in ids} == set(PATH_PLAIN_HELPERS),
        "every plain helper sits in exactly one priced class",
    )
    if bad:
        return 1
    print(
        "Z30/Z32/Z34: self-test PASS (decoder vectors, addend rule, comparator red team, "
        "the path certificate's red team — sound shapes, broken loops refused by name, "
        "the pricer against brute force; the helper measure's own longest paths, loop "
        "trips, and inlined callees)"
    )
    return 0


# ── main ────────────────────────────────────────────────────────────────


def main() -> int:
    # The mode words ride argv (the theorem gate's own shape — `assert`
    # is a reserved word, and argparse's dest collision is the shape
    # the family learned to route around).
    modes = [a for a in sys.argv[1:] if not a.startswith("--binary")]
    binary_flag = None
    for a in sys.argv[1:]:
        if a.startswith("--binary"):
            binary_flag = a.split("=", 1)[-1] if "=" in a else None
    if "--self-test" in modes:
        return self_test()

    try:
        census = census_all()
    except (OSError, RuntimeError) as e:
        fail(str(e))
        return 2

    binary = binary_flag or "/opt/zyntralium/zyntralium"
    if "--live" in modes:
        return live_publication(census, str(Path(binary).resolve()))

    errors = atomic_reconciliation(census)
    errors.extend(consts_publication(census))

    # The walk multiplier, printed beside the D7 pins every run.
    mult = walk_multiplier(census)
    for prog, value in mult.items():
        if isinstance(value, float):
            info(f"the walk multiplier vs the D7 head pin — {prog}: {value}x")

    if "--assert" in modes:
        try:
            ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            fail(f"the wcet ledger cannot be read or parsed: {e}")
            return 2
        errors.extend(diff_rows(census, ledger))
        for obj in census.values():
            errors.extend(f"{r} — the path certificate refused" for r in obj["path_refusals"])
        if "error" in mult:
            errors.append(mult["error"])
        if errors:
            for e in errors:
                fail(e)
            return 1
        info(
            "the static census holds: masses, call inventories, loop/exit shapes, "
            "the Z18 reconciliation, the publication lock, and the path certificate "
            f"(dl {census['zyntralium-limiter.o']['programs']['enforce_dl']['path_bound']} insns, "
            f"ul {census['zyntralium-limiter.o']['programs']['enforce_ul']['path_bound']} insns) all green"
        )
        return 0

    # The census printout.
    print(json.dumps(census, indent=1, sort_keys=True))
    if errors:
        for e in errors:
            print(f"NOTE (unasserted): {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

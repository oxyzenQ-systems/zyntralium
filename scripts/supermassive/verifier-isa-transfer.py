#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Z36 effect projection and belt litmus. See NIGHT_Z36_ISA_LAW.md for premises.

A successful segment changes at most one physical word. The replay keeps
successful effects and their arguments, not the order of plain observations.
Failed attempts stutter. No inference from a Rust ordering to a JIT barrier.
"""

import re
from itertools import permutations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# (Z17 transition, physical word, instruction family, signed unit ledger moves).
# Each move scales by that event's nonnegative amount. Entered is on the RHS.
# D3 deliberately takes the weaker, non-fetch lowering as a stress case.
EFFECTS = {
    "R1": ("refill_seed_clamp", "pool", "cas", "-pool +burned"),
    "R2": ("refill_window_take", "window", "cas", ""),
    "R3": ("refill_credit", "pool", "fetch", "+pool +entered"),
    "R4": ("refill_cap_clamp", "pool", "cas", "-pool +burned"),
    "R5": ("refill_frac_write", "fraction", "store", ""),
    "C": ("consume_seg", "target", "cas", "-target +spent"),
    "D1": ("draw_stamp_seg", "draw", "cas", ""),
    "D2": ("draw_pool_take_seg", "pool", "cas", "-pool +inflight"),
    "D3": ("draw_leaf_credit_seg", "leaf", "add", "+leaf -inflight"),
    "D4": ("draw_rollback_seg", "draw", "cas", ""),
    "X": ("debt_charge_seg", "debt", "cas", ""),
    "P1": ("debt_pay_tokens_seg", "target", "cas", "-target +paid"),
    "P2": ("debt_pay_forgive_seg", "debt", "cas", ""),
    "B1": ("belt_zero_seg", "leaf", "cas", "-leaf +burned"),
    "B2": ("belt_stamp_gated_seg", "stamp", "store", ""),
    "M": ("mutate_seg", "generation", "external", ""),
    "I": ("init_seg", "birth", "external", ""),
}
# Maximal effect paths. Prefixes include the seed-only, heal, lost-race,
# failed forgiveness and armed-but-not-yet-landed cases. Empty paths stutter.
PATHS = (
    "R1 R2 R3 R4 R5",
    "R1 R2 R3 R5",
    "R2 R3 R4 R5",
    "R2 R3 R5",
    "C",
    "D1 D2 D3",
    "D1 D4",
    "X",
    "P1 P2",
    "B1 B2",
    "B2",
    "M",
    "I",
)
# Successful effects only. A failed exclusive compare need not acquire.
ARM = {"cas": "ar", "fetch": "ar", "add": "", "store": "", "external": ""}
X86 = {**ARM, "add": "ar"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inventory():
    source = (ROOT / "proofs/src/interleave_segments.rs").read_text()
    names = set(re.findall(r"^pub fn (\w+)\(", source, re.M))
    excluded = {"run_refill_direct", "belt_stamp_quiet_seg", "belt_stamp_ungated_seg"}
    require(names == {row[0] for row in EFFECTS.values()} | excluded, "Z17 segment inventory drift")
    require(set(" ".join(PATHS).split()) == set(EFFECTS), "missing effect path")
    # A stale-zero observation can authorize a stamp without any CAS.
    for file, bucket in (("drr_flow", "bkt"), ("cake_flow", "flow")):
        text = (ROOT / f"ebpf/src/{file}.rs").read_text().replace(f"({bucket}", "(bucket")
        shape = """if gen_stamp_read(bucket) != generation {
            let stale = tokens_read(bucket);
            let zeroed = stale == 0 || tokens_cas(bucket, stale, 0);
            if zeroed { gen_stamp_write(bucket, generation); }
        }"""
        require(" ".join(shape.split()) in " ".join(text.split()), f"{file}: review belt litmus")


def check_moves(effects):
    accounts = {"pool", "leaf", "target", "inflight", "spent", "paid", "burned", "entered"}
    for key, (_, word, _, moves) in effects.items():
        terms = moves.split()
        require(all(t[1:] in accounts and t[0] in "+-" for t in terms), key)
        require(bool(terms) == (word in {"pool", "leaf", "target"}), key)
        if terms:
            require(terms[0][1:] == word, f"{key}: wrong physical stock")
        balance = sum((1 if t[0] == "+" else -1) * (-1 if t[1:] == "entered" else 1) for t in terms)
        require(balance == 0, f"{key}: ledger delta {balance}")


def check_order(lowering, effects=EFFECTS):
    """Every adjacent effect must be ordered even if all independent loads float."""
    edges = set()
    for path in PATHS:
        steps = path.split()
        for credit, take in (("D3", "D2"), ("P2", "P1"), ("R3", "R2")):
            if credit in steps:
                require(
                    steps.count(credit) == 1 and steps[: steps.index(credit)].count(take) == 1,
                    f"unpaired {credit}",
                )
        for a, b in zip(steps, steps[1:]):
            _, x, op1, _ = effects[a]
            _, y, op2, _ = effects[b]
            if x == y or "a" in lowering[op1] or "r" in lowering[op2]:
                edges.add((a, b))
            else:
                raise ValueError(f"unordered {a}->{b}")
    return edges


def belt_outcomes(ordered):
    """Complete linear extensions of a four-event cut on two words.

    A zeroes stock then stamps. B (a later generation) compares the
    stamp then reads stock. Only the read pair can float in this cut.
    A has won. B's eventual compare can fail, making the stale read inert.
    """
    outcomes = set()
    for order in permutations(("zero", "publish", "stamp", "stock")):
        if order.index("zero") > order.index("publish"):
            continue
        if ordered and order.index("stamp") > order.index("stock"):
            continue
        stamp = int(order.index("publish") < order.index("stamp"))
        stock = int(order.index("stock") < order.index("zero"))
        outcomes.add((stamp, stock))
    return outcomes


def fresh_violations(latest, returning, chained):
    """Empty fast path over the orders of credit, bump and belt read.

    The belt stamps when its stock read returns zero or its zero CAS wins.
    A dead credit landed before the read leaves stock 500. A latest-value
    read (TSO) or a returning RMW sees 500 and zeroes it. A plain read on
    a weak seat may return the initial zero: the dead stockpile is then
    stamped current (stale). The bump precedes the read; with the chain
    the dead credit precedes the bump. Without it a credit landing after
    the read is the in-flight residual, on every model.
    """
    causes = set()
    for order in permutations(("credit", "bump", "read")):
        if order.index("bump") > order.index("read"):
            continue
        if chained and order.index("credit") > order.index("bump"):
            continue
        credited = order.index("credit") < order.index("read")
        if not credited:
            causes.add("inflight")
        elif not (latest or returning):
            causes.add("stale")
    return causes


def main():
    inventory()
    check_moves(EFFECTS)
    for arch, lowering in (("x86-64", X86), ("arm64-success", ARM)):
        edges = check_order(lowering)
        print(f"Z36 {arch}: {len(EFFECTS)} effects, {len(PATHS)} paths, {len(edges)} ordered pairs")
    sc = belt_outcomes(True)
    weak = belt_outcomes(False)
    require(len(sc) == 3 and weak - sc == {(1, 1)}, "belt witness changed")
    # Mirror of the herd7 table in NIGHT_Z36_ISA_LAW.md (litmus suite beside it):
    # (chained, chain broken) per seat.
    seats = {
        "x86-64": (fresh_violations(True, False, True), fresh_violations(True, False, False)),
        "arm64": (fresh_violations(False, False, True), fresh_violations(False, False, False)),
        "returning RMW": (
            fresh_violations(False, True, True),
            fresh_violations(False, True, False),
        ),
    }
    require(seats["x86-64"] == (set(), {"inflight"}), "TSO must shut the door")
    require(seats["arm64"] == ({"stale"}, {"stale", "inflight"}), "arm64 admits the stale zero")
    require(seats["returning RMW"] == (set(), {"inflight"}), "returning RMW must shut the door")
    for name, (chained, broken) in seats.items():
        print(
            f"Z36 fast path {name}: chained {sorted(chained) or 'no violation'}, broken {sorted(broken)}"
        )
    # Negative controls: the weaker D3 has no release to rescue D2,
    # and a missing inflight debit would make a credit create stock.
    for fn, arg, fault in (
        (
            lambda effects: check_order(ARM, effects),
            {**EFFECTS, "D2": ("draw_pool_take_seg", "pool", "add", "-pool +inflight")},
            "unordered D2->D3",
        ),
        (check_moves, {**EFFECTS, "D3": (*EFFECTS["D3"][:3], "+leaf")}, "D3: ledger delta 1"),
    ):
        try:
            fn(arg)
        except ValueError as error:
            require(str(error) == fault, f"wrong rejection: {error}")
        else:
            raise ValueError(f"surviving mutant: {fault}")
    print("Z36 belt: SC=3, floating reads=4, extra (stamp=1, stock=1). Effect projection only.")


if __name__ == "__main__":
    main()

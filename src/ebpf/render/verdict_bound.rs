// SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! night-frontier-Z30 (D31): the verdict path's static instruction
//! census — the SHIPPED BYTES' own inventory, published on the two
//! machine-scope JSON surfaces beside the mirror's measured
//! distribution (the `self_cost` block's runtime half; this is the
//! static half of the same story). One writer, two documents, one
//! wire law (the selfcost family's own discipline): `status
//! --print-json` and `ee <target> --depth --print-json` both carry
//! the `verdict_bound` block, additive at the document tail,
//! numeric-only (the HistJson discipline: numbers, never formatted
//! strings), always present — the block is a property of the binary
//! itself, never of a session, a kernel state, or a sample.
//!
//! The published figures derive mechanically from the two embedded
//! objects (the census: scripts/supermassive/verifier-wcet-
//! census.py, a raw ELF walk) and are pinned in
//! scripts/supermassive/verifier-wcet-ledger.json — the three-way
//! lock: the OBJECT the census walks, the LEDGER the battery gates,
//! and THESE CONSTANTS the binary publishes all name the same
//! numbers, and the verifier battery's census row asserts all three
//! against each other on every push (a drift in any one reddens the
//! battery before it can ride a release out).
//!
//! THE PATH CERTIFICATE (night-frontier-Z32, the D31 reopen
//! closed): on any input a verdict program executes at most
//! `path_bound` BPF instructions — its own bytes, every callee it
//! calls inlined at the site (a b2b call is one instruction plus the
//! callee's longest run), every helper call as one instruction,
//! ldimm64 as one. The proof rides three laws the census refuses by
//! name: the call graph is acyclic, every reached body is a DAG or
//! carries the one counted for-loop whose trip count the bytes
//! state (`loop_bound`: a 32-bit latch `if R != C` on a
//! callee-saved counter — or its De Morgan mirror `if R == C` taken
//! to the exit, the spelling the Z35 block layout emitted for the
//! walk loop — with exactly one writer inside the cycle and an
//! immediate init outside it with no writer between it and the
//! cycle's unique entry), and every helper is plain. `cfg_cycles`
//! is the TRUE cycle census (Tarjan over the real edges). The first
//! refusal (D31) read the 53/48 backward jumps as bounded retry
//! loops whose bounds lived in the verifier's proof; the SCC census
//! found that only ONE backward jump per enforcement program closes a
//! cycle — the MMSPA ancestor walk (`for level in 0..MMSPA_MAX_DEPTH`,
//! one bpf_skb_ancestor_cgroup_id call and one policy-map lookup per
//! level, the helper's 0 as the early exit), its bound sitting in the
//! ELF as the latch immediate (32 = MMSPA_MAX_DEPTH) — and the rest
//! are merged-epilogue gotos that close nothing, while the three
//! cyclic compiler builtins (bcmp, memcmp, memmove) are dead
//! emissions no program reaches. Branch feasibility is not modeled:
//! the bound is the CFG's longest path, sound on every input and
//! possibly loose (a branch the bytes cannot take may still be
//! counted). The reshape lever (one attempt plus fail-open) stays an
//! owner act for tightness, never a precondition of the certificate.
//!
//! THE HELPER BOUND (night-frontier-Z34, D37): the same longest-path
//! pricer under a second measure — a helper call of the priced class
//! weighs one, every other instruction zero — answers, per class,
//! the most helpers of that class any input can execute through the
//! verdict path (every callee inlined at its site, the counted loop
//! at its proven trips). A helper call is one instruction to the
//! path certificate while its kernel-internal work is a function of
//! its own; the helper bound is the structural ceiling on those
//! expensive events, each class on its own longest path (a path with
//! more map lookups can be the shorter one in instructions, so the
//! class bounds are each sound on every input and none is a joint
//! maximum with another). The classes cover the whole plain-helper
//! allowlist. The unit stays the event by design: no nanosecond
//! figure is derived here, the runtime envelope stays the mirror's.
//!
//! Schema: NO BUMP. The block is display-only (no map byte moves,
//! no kernel-state meaning changes — the additive JSON contract the
//! endpoint-rate and self_cost additions rode: a display-side
//! addition is a minor-version surface, never a forced reload).

use crate::json::write::write_number;

// The static census of the two enforcement programs, as the shipped
// limiter object carries them (the byte-identical-by-construction
// lane the dual-builder witness ties to the manifest pins; the same
// numbers for every ISA seat the witness covers). Every constant is
// asserted against the census walk per push — the three-way lock
// above; none is a hope.
pub const ENFORCE_DL_INSNS: u64 = 3117;
pub const ENFORCE_DL_EXITS: u64 = 1;
pub const ENFORCE_DL_BACK_EDGES: u64 = 57;
pub const ENFORCE_DL_ATOMIC_DW: u64 = 109;
pub const ENFORCE_DL_HELPER_CALLS: u64 = 84;
pub const ENFORCE_DL_B2B_CALLS: u64 = 14;
pub const ENFORCE_DL_CFG_CYCLES: u64 = 1;
pub const ENFORCE_DL_LOOP_BOUND: u64 = 32;
pub const ENFORCE_DL_PATH_BOUND: u64 = 2536;
// night-frontier-Z34 (D37): the per-class helper bound, the same
// three-way lock (the census prices each class over the same CFG).
pub const ENFORCE_DL_BOUND_MAP_LOOKUP: u64 = 74;
pub const ENFORCE_DL_BOUND_MAP_UPDATE: u64 = 12;
pub const ENFORCE_DL_BOUND_MAP_DELETE: u64 = 1;
pub const ENFORCE_DL_BOUND_PACKET_READ: u64 = 2;
pub const ENFORCE_DL_BOUND_SOCKET_COOKIE: u64 = 2;
pub const ENFORCE_DL_BOUND_SETSOCKOPT: u64 = 0;
pub const ENFORCE_DL_BOUND_SOCK_OPS_FLAGS: u64 = 0;
pub const ENFORCE_DL_BOUND_CGROUP_ID: u64 = 33;
pub const ENFORCE_DL_BOUND_ECN_SET_CE: u64 = 1;
pub const ENFORCE_DL_BOUND_SK_STORAGE: u64 = 2;
pub const ENFORCE_DL_BOUND_CLOCK: u64 = 5;

pub const ENFORCE_UL_INSNS: u64 = 3102;
pub const ENFORCE_UL_EXITS: u64 = 1;
pub const ENFORCE_UL_BACK_EDGES: u64 = 60;
pub const ENFORCE_UL_ATOMIC_DW: u64 = 109;
pub const ENFORCE_UL_HELPER_CALLS: u64 = 84;
pub const ENFORCE_UL_B2B_CALLS: u64 = 14;
pub const ENFORCE_UL_CFG_CYCLES: u64 = 1;
pub const ENFORCE_UL_LOOP_BOUND: u64 = 32;
pub const ENFORCE_UL_PATH_BOUND: u64 = 2519;
pub const ENFORCE_UL_BOUND_MAP_LOOKUP: u64 = 74;
pub const ENFORCE_UL_BOUND_MAP_UPDATE: u64 = 12;
pub const ENFORCE_UL_BOUND_MAP_DELETE: u64 = 1;
pub const ENFORCE_UL_BOUND_PACKET_READ: u64 = 2;
pub const ENFORCE_UL_BOUND_SOCKET_COOKIE: u64 = 2;
pub const ENFORCE_UL_BOUND_SETSOCKOPT: u64 = 0;
pub const ENFORCE_UL_BOUND_SOCK_OPS_FLAGS: u64 = 0;
pub const ENFORCE_UL_BOUND_CGROUP_ID: u64 = 33;
pub const ENFORCE_UL_BOUND_ECN_SET_CE: u64 = 1;
pub const ENFORCE_UL_BOUND_SK_STORAGE: u64 = 2;
pub const ENFORCE_UL_BOUND_CLOCK: u64 = 5;

/// The wire contract (the S1 law: field order = declaration order,
/// one compact line, numeric-only): one row per enforcement
/// program, the fields the census pins — `insns` (the exact static
/// instruction mass), `exits` (the merged single exit the shipped
/// bytes carry), `back_edges` (the backward jumps, counted — the
/// exhibit the first WCET refusal read as loops), `atomic_dw`
/// (the BPF_ATOMIC RMW population, reconciled with the Z18 census),
/// `helper_calls` (the kernel helper invocations), `b2b_calls`
/// (the bpf2bpf call sites — the Z14 callee family plus the
/// compiler builtins), then the path certificate's three:
/// `cfg_cycles` (the TRUE cycle census over the real edges),
/// `loop_bound` (the counted loop's proven trip count, 0 where
/// none), and `path_bound` (the per-path instruction bound — the
/// most BPF instructions any input executes, callees inlined).
pub(crate) fn write_verdict_bound_json(out: &mut String) {
    out.push_str("{\"enforce_dl\":{\"insns\":");
    write_number(out, ENFORCE_DL_INSNS);
    out.push_str(",\"exits\":");
    write_number(out, ENFORCE_DL_EXITS);
    out.push_str(",\"back_edges\":");
    write_number(out, ENFORCE_DL_BACK_EDGES);
    out.push_str(",\"atomic_dw\":");
    write_number(out, ENFORCE_DL_ATOMIC_DW);
    out.push_str(",\"helper_calls\":");
    write_number(out, ENFORCE_DL_HELPER_CALLS);
    out.push_str(",\"b2b_calls\":");
    write_number(out, ENFORCE_DL_B2B_CALLS);
    out.push_str(",\"cfg_cycles\":");
    write_number(out, ENFORCE_DL_CFG_CYCLES);
    out.push_str(",\"loop_bound\":");
    write_number(out, ENFORCE_DL_LOOP_BOUND);
    out.push_str(",\"path_bound\":");
    write_number(out, ENFORCE_DL_PATH_BOUND);
    out.push_str(",\"helper_bound\":{");
    write_helper_bound(
        out,
        &[
            ("map_lookup", ENFORCE_DL_BOUND_MAP_LOOKUP),
            ("map_update", ENFORCE_DL_BOUND_MAP_UPDATE),
            ("map_delete", ENFORCE_DL_BOUND_MAP_DELETE),
            ("packet_read", ENFORCE_DL_BOUND_PACKET_READ),
            ("socket_cookie", ENFORCE_DL_BOUND_SOCKET_COOKIE),
            ("setsockopt", ENFORCE_DL_BOUND_SETSOCKOPT),
            ("sock_ops_flags", ENFORCE_DL_BOUND_SOCK_OPS_FLAGS),
            ("cgroup_id", ENFORCE_DL_BOUND_CGROUP_ID),
            ("ecn_set_ce", ENFORCE_DL_BOUND_ECN_SET_CE),
            ("sk_storage", ENFORCE_DL_BOUND_SK_STORAGE),
            ("clock", ENFORCE_DL_BOUND_CLOCK),
        ],
    );
    out.push_str("},\"enforce_ul\":{\"insns\":");
    write_number(out, ENFORCE_UL_INSNS);
    out.push_str(",\"exits\":");
    write_number(out, ENFORCE_UL_EXITS);
    out.push_str(",\"back_edges\":");
    write_number(out, ENFORCE_UL_BACK_EDGES);
    out.push_str(",\"atomic_dw\":");
    write_number(out, ENFORCE_UL_ATOMIC_DW);
    out.push_str(",\"helper_calls\":");
    write_number(out, ENFORCE_UL_HELPER_CALLS);
    out.push_str(",\"b2b_calls\":");
    write_number(out, ENFORCE_UL_B2B_CALLS);
    out.push_str(",\"cfg_cycles\":");
    write_number(out, ENFORCE_UL_CFG_CYCLES);
    out.push_str(",\"loop_bound\":");
    write_number(out, ENFORCE_UL_LOOP_BOUND);
    out.push_str(",\"path_bound\":");
    write_number(out, ENFORCE_UL_PATH_BOUND);
    out.push_str(",\"helper_bound\":{");
    write_helper_bound(
        out,
        &[
            ("map_lookup", ENFORCE_UL_BOUND_MAP_LOOKUP),
            ("map_update", ENFORCE_UL_BOUND_MAP_UPDATE),
            ("map_delete", ENFORCE_UL_BOUND_MAP_DELETE),
            ("packet_read", ENFORCE_UL_BOUND_PACKET_READ),
            ("socket_cookie", ENFORCE_UL_BOUND_SOCKET_COOKIE),
            ("setsockopt", ENFORCE_UL_BOUND_SETSOCKOPT),
            ("sock_ops_flags", ENFORCE_UL_BOUND_SOCK_OPS_FLAGS),
            ("cgroup_id", ENFORCE_UL_BOUND_CGROUP_ID),
            ("ecn_set_ce", ENFORCE_UL_BOUND_ECN_SET_CE),
            ("sk_storage", ENFORCE_UL_BOUND_SK_STORAGE),
            ("clock", ENFORCE_UL_BOUND_CLOCK),
        ],
    );
    out.push_str("}}");
}

/// One program's per-class helper bound (night-frontier-Z34): the
/// class names in the census's order, each with its published
/// constant — the wire order is the ledger's order, pinned exactly.
fn write_helper_bound(out: &mut String, rows: &[(&str, u64)]) {
    for (index, (class, bound)) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(class);
        out.push_str("\":");
        write_number(out, *bound);
    }
    out.push('}');
}

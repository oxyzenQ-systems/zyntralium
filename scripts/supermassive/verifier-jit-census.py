#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Z36: compare decoded x86-64 RMWs with D18 while Z9 owns the live pins."""

import argparse
import ctypes
import json
import os
import platform
import struct
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM

SHAPE = Path(__file__).with_name("verifier-atomic-shape.json")
DIRECTIONS = {"enforce_dl": "cgroup_skb/ingress", "enforce_ul": "cgroup_skb/egress"}
OPS = {"add": "atomic_add", "xadd": "fetch_add", "cmpxchg": "cmpxchg", "xchg": "xchg"}


def census(image):
    """Decode from function entry. Never scan for prefixes inside immediates."""
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    sites = []
    implicit = end = 0
    for insn in decoder.disasm(image, 0):
        end = insn.address + insn.size
        locked = 0xF0 in insn.prefix
        op = insn.mnemonic.removeprefix("lock ")
        if not locked and op not in ("xchg", "xadd", "cmpxchg"):
            continue
        mem = [operand for operand in insn.operands if operand.type == X86_OP_MEM]
        if not mem and op == "xchg" and not locked:
            continue  # register exchange is not a memory barrier
        if op not in OPS or len(mem) != 1 or mem[0].size != 8 or not (locked or op == "xchg"):
            raise ValueError(f"unexpected RMW at +{insn.address:#x}: {insn.mnemonic} {insn.op_str}")
        sites.append(OPS[op])
        implicit += int(not locked)
    if not end or end != len(image):
        raise ValueError(f"incomplete disassembly: {end}/{len(image)} bytes")
    return sites, implicit


def translated_sites(code):
    families = {0: "atomic_add", 1: "fetch_add", 0xE1: "xchg", 0xF1: "cmpxchg"}
    sites = []
    for opcode, imm in struct.iter_unpack("<B3xI", code):
        if opcode & 0xE7 == 0xC3:  # BPF_STX | BPF_ATOMIC, any width
            if opcode != 0xDB or imm not in families:
                raise ValueError(f"unexpected translated atomic: {opcode:#x}/{imm:#x}")
            sites.append(families[imm])
    return sites


def check(image, lengths, translated, section, pins):
    if len(lengths) < 2 or min(lengths) <= 0 or sum(lengths) != len(image):
        raise ValueError(f"invalid JIT function partition {lengths} for {len(image)} bytes")
    sites = []
    offset = implicit = 0
    for size in lengths:
        part, n = census(image[offset : offset + size])
        if offset == 0:
            split = len(part)
        sites.extend(part)
        offset += size
        implicit += n
    expected = translated_sites(translated)
    if sites != expected:
        mismatch = next(
            (i for i, pair in enumerate(zip(sites, expected)) if pair[0] != pair[1]),
            min(len(sites), len(expected)),
        )
        raise ValueError(
            f"JIT vs translated at RMW {mismatch}: {sites[mismatch : mismatch + 1]} != {expected[mismatch : mismatch + 1]}"
        )
    entry, callees = Counter(sites[:split]), Counter(sites[split:])
    if dict(entry) != pins[section]:
        raise ValueError(f"{section}: JIT {dict(entry)} != D18 {pins[section]}")
    # The verifier can eliminate unreachable callee instructions before JIT.
    # Only the callee CAS population may shrink. Every survivor must match.
    missing = Counter(pins[".text"])
    missing.subtract(callees)
    if missing not in (Counter(), Counter(cmpxchg=3)):
        raise ValueError(f"unexpected callee delta from D18: {dict(missing)}")
    return f"entry={dict(entry)} callees={dict(callees)} translated={len(expected)} implicit_xchg={implicit}"


def bpf(cmd, attr):
    libc = ctypes.CDLL(None, use_errno=True)
    rc = libc.syscall(321, cmd, attr, len(attr))  # x86-64 __NR_bpf
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return rc


def dump(name):
    # One fd for both size and bytes, even if the pin is replaced.
    path = ctypes.create_string_buffer(f"/sys/fs/bpf/zyntralium/{name}".encode())
    fd = bpf(7, struct.pack("<QII", ctypes.addressof(path), 0, 0))  # BPF_OBJ_GET
    try:
        # Frozen UAPI bpf_prog_info prefix, through jited_func_lens.
        info = ctypes.create_string_buffer(128)
        attr = struct.pack("<IIQ", fd, len(info), ctypes.addressof(info))
        bpf(15, attr)  # BPF_OBJ_GET_INFO_BY_FD
        kind, pid, size, xsize = struct.unpack_from("<II8xII", info)
        n = struct.unpack_from("<I", info, 108)[0]
        if (
            kind != 8
            or not pid
            or not 0 < size <= 1 << 24
            or not 0 < xsize <= 1 << 24
            or not 1 < n <= 256
        ):
            raise ValueError(f"{name}: invalid CGROUP_SKB JIT metadata {kind, pid, size, n}")
        lengths = (ctypes.c_uint32 * n)()
        image = ctypes.create_string_buffer(size)
        translated = ctypes.create_string_buffer(xsize)
        # Clear unrelated in/out lengths (maps, ksyms).
        ctypes.memset(info, 0, len(info))
        struct.pack_into(
            "<IIQQ", info, 16, size, xsize, ctypes.addressof(image), ctypes.addressof(translated)
        )
        struct.pack_into("<I", info, 108, n)
        struct.pack_into("<Q", info, 120, ctypes.addressof(lengths))
        bpf(15, attr)
        if (
            struct.unpack_from("<II8xII", info) != (kind, pid, size, xsize)
            or struct.unpack_from("<I", info, 108)[0] != n
        ):
            raise ValueError(f"{name}: JIT metadata changed during dump")
        return pid, image.raw, list(lengths), translated.raw
    finally:
        os.close(fd)


def self_test():
    # One of each, a register xchg and a movabs containing a fake lock add.
    entry = bytes.fromhex("f0480108 f0480fc108 f0480fb108 4887d1 48b8 f048010800000000")
    pins = {"main": {"cmpxchg": 1, "atomic_add": 1, "fetch_add": 1}, ".text": {"xchg": 1}}
    translated = b"".join(struct.pack("<B3xI", 0xDB, i) for i in (0, 1, 0xF1, 0xE1))
    for code in ("488708", "f0488708"):
        tail = bytes.fromhex(code)
        result = check(entry + tail, [len(entry), len(tail)], translated, "main", pins)
        if not result.endswith(f"implicit_xchg={int(len(tail) == 3)}"):
            raise ValueError("memory exchange double counted or lost")
    for fault in ("", "4887d1", "8708", "4887080f", "488708488708", "480fb108", "f0480108"):
        tail = bytes.fromhex(fault)
        try:
            check(entry + tail, [len(entry), len(tail)], translated, "main", pins)
        except ValueError:
            continue
        raise ValueError(f"accepted corrupt callee: {fault!r}")
    # Equal totals cannot conceal a family permutation or section swap.
    swapped = translated[8:16] + translated[:8] + translated[16:]
    tail = bytes.fromhex("488708")
    for code, split, fault in (
        (swapped, len(entry), "JIT vs translated"),
        (translated, 4, "main: JIT"),
        (translated.replace(b"\xdb", b"\xc3"), len(entry), "unexpected translated atomic"),
    ):
        try:
            check(entry + tail, [split, len(entry) + len(tail) - split], code, "main", pins)
        except ValueError as error:
            if not str(error).startswith(fault):
                raise
        else:
            raise ValueError(f"surviving mutant: {fault}")
    print("Z36 JIT decoder self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--live", action="store_true")
    args = parser.parse_args()
    self_test()
    if args.live:
        if platform.machine() != "x86_64":
            raise ValueError("only the x86-64 lowering is measured")
        pins = json.loads(SHAPE.read_text())["objects"]["zyntralium-limiter.o"]["sections"]
        seen = set()
        for name, section in DIRECTIONS.items():
            pid, image, lengths, translated = dump(name)
            if pid in seen:
                raise ValueError("one program pinned for both directions")
            seen.add(pid)
            print(
                f"Z36 {platform.release()} {name} id={pid} {check(image, lengths, translated, section, pins)}"
            )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.

"""verifier-bootclock-test.py — the boot-clock span's live witness (night-frontier-Z31, D34).

THE LAW (schema v38): the kernel object reads one clock, the boot clock
(bpf_ktime_get_boot_ns — monotonic time PLUS the suspend total), and
userspace translates a --during span into the same domain
(CLOCK_BOOTTIME). A span is a wall promise: before v38 the object read
the monotonic clock, which does not count suspend, so a span on a host
that slept outlived its promise by exactly the slept time.

THE WITNESS (runner-native, root):
  * the control — a 3 s span at 100kb on a fresh cgroup with a UDP
    receiver inside it; a datagram blast INSIDE the span must be
    policed (the drop counter moves): enforcement is alive while the
    span is active, the premise every later row rides.
  * the suspend — the host is asked to sleep past the span's end and
    the boot-minus-monotonic delta measured around the attempt is the
    truth, never the request. By default the ask is made only on BARE
    METAL: a virtual machine is not promised to resume from any
    suspend state, and two hosted runners hung their jobs to the
    15-minute timeout proving it (run 53119518979 on `rtcwake -m mem`,
    run 53121787923 on `rtcwake -m freeze` with an RTC alarm). On bare
    metal the ask is rtcwake into `freeze` and only when an RTC alarm
    device exists; a human run that knows its host may name a state
    (--suspend-mode mem, the laptop witness) or none. When the host is
    virtual, offers no state this leg may ask for, has no RTC, or
    sleeps under the span's remainder, the post-sleep row SKIPS with
    the measured numbers — stated, never faked.
  * the law — right after a real sleep, with the monotonic clock
    still INSIDE the span, a second blast must answer the unlimited
    miss shape: the drop counter does not move (the span expired on
    the boot clock) and status --print-json reads the window as
    expired. Under the v23 clock the span would still police here.
The static half rides the wcet census (helper id 125 in the shipped
object); the rootless pins ride test/ebpf/limiter/bootclock_tests.rs.

Usage:
  sudo python3 scripts/supermassive/verifier-bootclock-test.py --binary /usr/local/bin/zyntralium
  python3 scripts/supermassive/verifier-bootclock-test.py --self-test
Root and eBPF ARE required for the live legs; --self-test needs none:
the verdict logic on recorded shapes and the suspend-state classifier.
"""

import argparse
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

CG_ROOT = Path("/sys/fs/cgroup")
POWER_STATE = Path("/sys/power/state")
RTC_CLASS = Path("/sys/class/rtc")  # rtcwake programs its alarm on rtc0
DMIS = (
    Path("/sys/class/dmi/id/sys_vendor"),
    Path("/sys/class/dmi/id/product_name"),
    Path("/sys/class/dmi/id/bios_vendor"),
)
HYPERVISOR_MARKERS = (
    "amazon",
    "microsoft",
    "vmware",
    "qemu",
    "xen",
    "kvm",
    "google",
    "oracle",
    "openstack",
    "hyper-v",
    "virtual machine",
    "bochs",
    "parallels",
    "bhyve",
)

SPAN_SECONDS = 3
RATE = "100kb"  # the parser's unit: 100,000 bytes per second, a 100 KB burst
PAYLOAD = 1000
BLAST = 300  # 300 KB per blast: the burst admits ~100 datagrams, the rest drop
BLAST_PACE_NS = 400_000
SETTLE_NS = 400_000_000

FAILURES: list[str] = []
SKIPS: list[str] = []


def fail(msg: str) -> None:
    FAILURES.append(msg)
    print(f"FAIL: {msg}")
    print(f"::error::{msg}")


def skip(msg: str) -> None:
    SKIPS.append(msg)
    print(f"Z34: SKIP: {msg}")


def info(msg: str) -> None:
    print(f"Z34: {msg}")


def mono_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def boot_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


# ── The verdict logic (pure: the live leg and the self-test share it) ──


def span_expired_on(boot_elapsed_ns: int, span_ns: int) -> bool:
    """The object's verdict on the boot clock: the span ends when the
    boot clock (monotonic plus the suspend total) reaches its end."""
    return boot_elapsed_ns >= span_ns


def hypervisor_from(cpuinfo_flags: str, dmi_text: str) -> str | None:
    """The hypervisor the host's own tables name, None on bare metal:
    the CPU's `hypervisor` flag first (every x86 hypervisor sets it —
    KVM, Hyper-V, Xen HVM, VMX), then the DMI vendor strings."""
    if "hypervisor" in cpuinfo_flags.lower().split():
        return "the cpu hypervisor flag"
    text = dmi_text.lower()
    for marker in HYPERVISOR_MARKERS:
        if marker in text:
            return marker
    return None


def hypervisor() -> str | None:
    """hypervisor_from on this host's /proc/cpuinfo and DMI tables."""
    try:
        flags = ""
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("flags"):
                flags = line.split(":", 1)[1] if ":" in line else ""
                break
        dmi = " ".join(path.read_text() for path in DMIS if path.exists())
    except OSError:
        return None
    return hypervisor_from(flags, dmi)


def suspend_mode(states: str, requested: str = "auto", virtual: str | None = None) -> str | None:
    """The sleep this leg asks the host for, by the kernel's own listing:
    by default (`auto`) only on bare metal, and there `freeze`
    (suspend-to-idle) whenever it is offered — a virtual machine is
    never asked, whatever it lists (two hosted runners hung their jobs:
    run 53119518979 on `mem`, run 53121787923 on `freeze` with an RTC
    alarm). `mem` or `freeze` named by a human run is asked when the
    listing offers it; `none` asks for nothing. None when nothing may
    be asked."""
    offered = states.replace("[", " ").replace("]", " ").split()
    if requested == "none":
        return None
    if requested in ("mem", "freeze"):
        return requested if requested in offered else None
    if virtual is not None:
        return None
    return "freeze" if "freeze" in offered else None


def judge(
    control_drops: int, post_drops: int, slept_ns: int, mono_elapsed_ns: int, state: str | None
):
    """Return (findings, skipped): the control must police; the post-sleep
    blast is judged only when the host really slept past the span."""
    findings: list[str] = []
    skipped: list[str] = []
    span_ns = SPAN_SECONDS * 1_000_000_000
    if control_drops <= 0:
        findings.append(f"the control blast inside the span dropped nothing ({control_drops})")
    if slept_ns < span_ns:
        skipped.append(
            f"the host slept {slept_ns / 1e9:.2f} s, under the {SPAN_SECONDS} s span — the "
            "post-sleep blast cannot tell the two clocks apart here"
        )
        return findings, skipped
    if mono_elapsed_ns >= span_ns:
        skipped.append(
            f"the monotonic clock itself reached the span's end ({mono_elapsed_ns / 1e9:.2f} s) "
            "before the post-sleep blast — the resume took too long to be decisive"
        )
        return findings, skipped
    if post_drops != 0:
        findings.append(
            f"the span still policed after a real sleep: {post_drops} datagram(s) dropped while "
            f"the monotonic clock sat {mono_elapsed_ns / 1e9:.2f} s into a {SPAN_SECONDS} s span"
        )
    if state is not None and state != "expired":
        findings.append(
            f"status reads the window as {state!r} after a real sleep, expected expired"
        )
    return findings, skipped


# ── The self-test ────────────────────────────────────────────────────


def self_test() -> int:
    bad: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            bad.append(msg)

    check(span_expired_on(3_000_000_000, 3_000_000_000), "the end instant is expired")
    check(not span_expired_on(2_999_999_999, 3_000_000_000), "the last nanosecond is active")
    check(suspend_mode("freeze mem disk\n") == "freeze", "freeze by default, never mem")
    check(suspend_mode("freeze\n") == "freeze", "freeze when alone")
    check(suspend_mode("mem\n") is None, "mem alone is not asked by default")
    check(suspend_mode("[freeze] mem\n") == "freeze", "the selected marker parses")
    check(suspend_mode("") is None, "no state offered")
    check(suspend_mode("disk\n") is None, "disk alone is not a sleep this leg asks for")
    check(suspend_mode("freeze mem\n", "mem") == "mem", "mem only on an explicit ask")
    check(suspend_mode("freeze\n", "mem") is None, "an explicit mem ask is refused when unoffered")
    check(
        suspend_mode("freeze\n", "auto", "kvm") is None, "a virtual host is never asked by default"
    )
    check(suspend_mode("freeze\n", "auto", None) == "freeze", "bare metal is asked for freeze")
    check(suspend_mode("freeze\n", "none") is None, "none asks for nothing")
    check(
        suspend_mode("freeze\n", "freeze", "kvm") == "freeze",
        "an explicit ask overrides the host class",
    )
    check(
        hypervisor_from("flags : fpu tsc hypervisor", "") == "the cpu hypervisor flag",
        "the cpu flag",
    )
    check(hypervisor_from("flags : fpu tsc", "Amazon EC2") == "amazon", "the DMI vendor")
    check(hypervisor_from("flags : fpu tsc", "System manufacturer") is None, "bare metal")
    check(hypervisor_from("", "") is None, "an empty table is bare metal, not a guess")
    # A real sleep: the law holds.
    findings, skipped = judge(200, 0, 4_000_000_000, 900_000_000, "expired")
    check(findings == [] and skipped == [], f"the law's shape must pass: {findings} {skipped}")
    # The v23 verdict under the same sleep: still policing — must fail.
    findings, _ = judge(200, 150, 4_000_000_000, 900_000_000, "active")
    check(len(findings) == 2, f"a policed post-sleep blast must fail twice: {findings}")
    # No real sleep: skipped, never passed on a guess.
    findings, skipped = judge(200, 0, 0, 500_000_000, "active")
    check(findings == [] and len(skipped) == 1, f"a sleepless host must skip: {findings} {skipped}")
    # A resume that outlived the span on the monotonic clock: skipped.
    findings, skipped = judge(200, 0, 4_000_000_000, 3_500_000_000, "expired")
    check(len(skipped) == 1, f"a slow resume must skip: {skipped}")
    # A dead control: failed, whatever the post-sleep blast did.
    findings, _ = judge(0, 0, 4_000_000_000, 900_000_000, "expired")
    check(len(findings) == 1, f"a silent control must fail: {findings}")
    for msg in bad:
        print(f"FAIL: {msg}")
    print(f"Z34: self-test: {len(bad)} failed")
    return 1 if bad else 0


# ── The live leg ─────────────────────────────────────────────────────


def run(argv, timeout: int = 90, check: bool = False) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{argv}: rc={proc.returncode} {proc.stderr.strip()[:300]}")
    return proc


def receiver_child(cgroup_procs: str, port_w: int, hold_r: int) -> None:
    """Join the cgroup FIRST, then bind (sk_cgroup pins at creation); report
    the port; drain until the parent closes the hold pipe."""
    try:
        with open(cgroup_procs, "w") as handle:
            handle.write(str(os.getpid()))
        rsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        rsock.bind(("127.0.0.1", 0))
        os.write(port_w, str(rsock.getsockname()[1]).encode())
        os.close(port_w)
        rsock.setblocking(False)
        while True:
            ready, _, _ = select.select([rsock, hold_r], [], [], 1.0)
            if hold_r in ready:
                break
            if rsock in ready:
                try:
                    rsock.recvfrom(70_000)
                except OSError:
                    pass
        os._exit(0)
    except BaseException as exc:  # the child never returns
        os.write(2, f"Z34: receiver failed: {exc}\n".encode())
        os._exit(3)


def status_counts(binary: str, cgid: int) -> dict:
    proc = run([binary, "status", "--print-json"])
    if proc.returncode != 0:
        return {}
    doc = json.loads(proc.stdout)
    for row in doc.get("limits", []):
        if row.get("cgroup_id") == cgid:
            window = row.get("window") or {}
            return {
                "dropped": int(row.get("packets_dropped") or 0),
                "allowed": int(row.get("bytes_allowed") or 0),
                "state": window.get("state"),
                "end_wall_ns": window.get("end_wall_ns"),
            }
    return {}


def blast(port: int) -> int:
    ssock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    next_send = mono_ns()
    for _ in range(BLAST):
        now = mono_ns()
        if now < next_send:
            time.sleep((next_send - now) / 1e9)
        try:
            ssock.sendto(b"z" * PAYLOAD, ("127.0.0.1", port))
        except OSError:
            break
        next_send += BLAST_PACE_NS
    ssock.close()
    return BLAST


def try_suspend(seconds: int, mode: str) -> int:
    """Ask the host to sleep for `seconds`; return the boot-minus-
    monotonic growth around the attempt (the slept time as the kernel
    accounts it), whatever the request answered."""
    before = boot_ns() - mono_ns()
    # Only through an alarm: rtcwake programs the RTC before it writes
    # the state, so the sleep is bounded by hardware the frozen kernel
    # still trusts. Without the tool or without an RTC device the leg
    # asks for nothing — a sleep with no alarm could outlast the job.
    if shutil.which("rtcwake") is None or not (RTC_CLASS / "rtc0").exists():
        return 0
    run(["rtcwake", "-m", mode, "-s", str(seconds)], timeout=seconds * 4 + 60, check=False)
    return (boot_ns() - mono_ns()) - before


def live(binary: str, requested: str = "auto") -> int:
    if os.geteuid() != 0:
        fail("the live leg needs root (the eBPF attach and the suspend ask)")
        return 1
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        fail(f"the binary is not executable: {binary}")
        return 1
    states = POWER_STATE.read_text() if POWER_STATE.exists() else ""
    virtual = hypervisor()
    mode = suspend_mode(states, requested, virtual)
    rtc = (RTC_CLASS / "rtc0").exists()
    info(
        f"host: {'virtual (' + virtual + ')' if virtual else 'bare metal'}; "
        f"power states offered: {states.strip() or 'none'} -> {mode or 'no suspend'}; "
        f"rtc0 {'present' if rtc else 'absent'}; alarm tool "
        f"{'present' if shutil.which('rtcwake') else 'absent'}"
    )
    if virtual is not None and requested == "auto":
        skip(
            f"a virtual host ({virtual}) is never asked to sleep by default: "
            "run 53119518979 hung on mem and run 53121787923 on freeze with an RTC alarm"
        )
    if mode is not None and not (rtc and shutil.which("rtcwake")):
        skip("no RTC alarm device or no rtcwake: the leg asks for no sleep without an alarm")
        mode = None
    cg = CG_ROOT / "zbootclock"
    child = None
    try:
        cg.mkdir(exist_ok=False)
        cgid = os.stat(cg).st_ino
        port_r, port_w = os.pipe()
        hold_r, hold_w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(port_r)
            os.close(hold_w)
            receiver_child(str(cg / "cgroup.procs"), port_w, hold_r)
        os.close(port_w)
        os.close(hold_r)
        port = int(os.read(port_r, 16))
        os.close(port_r)
        time.sleep(SETTLE_NS / 1e9)

        apply = run(
            [
                binary,
                "strict",
                f"cg:{cgid}",
                "-d",
                RATE,
                "--during",
                f"{SPAN_SECONDS}s",
                "--no-test",
            ]
        )
        if apply.returncode != 0:
            fail(f"the apply refused: {apply.stderr.strip()[:200]}")
            return 1
        applied_mono = mono_ns()
        applied_boot = boot_ns()

        before = status_counts(binary, cgid)
        blast(port)
        time.sleep(SETTLE_NS / 1e9)
        control = status_counts(binary, cgid)
        control_drops = control.get("dropped", 0) - before.get("dropped", 0)
        info(
            f"control blast inside the span: dropped {control_drops} datagrams, state {control.get('state')}"
        )

        slept_ns = 0
        if mode is None:
            skip(
                f"no sleep this leg may ask for ({POWER_STATE}: {states.strip() or 'empty'}, "
                f"asked: {requested}): the post-sleep row is not judged"
            )
        else:
            slept_ns = try_suspend(SPAN_SECONDS + 2, mode)
            info(
                f"sleep attempt ({mode}): the boot clock grew {slept_ns / 1e9:.2f} s past the monotonic clock"
            )

        mono_elapsed = mono_ns() - applied_mono
        boot_elapsed = boot_ns() - applied_boot
        info(
            f"after the attempt: monotonic {mono_elapsed / 1e9:.2f} s into the span, "
            f"boot {boot_elapsed / 1e9:.2f} s (span {SPAN_SECONDS} s)"
        )
        before_post = status_counts(binary, cgid)
        blast(port)
        time.sleep(SETTLE_NS / 1e9)
        post = status_counts(binary, cgid)
        post_drops = post.get("dropped", 0) - before_post.get("dropped", 0)
        info(
            f"post-sleep blast: dropped {post_drops} datagrams, allowed grew "
            f"{post.get('allowed', 0) - before_post.get('allowed', 0)} bytes, state {post.get('state')}"
        )
        findings, skipped = judge(
            control_drops, post_drops, slept_ns, mono_elapsed, post.get("state")
        )
        for finding in findings:
            fail(finding)
        for note in skipped:
            skip(note)
        if not findings and not skipped:
            info(
                "the law holds on a real sleep: the span expired on the boot clock while the monotonic clock was still inside it"
            )
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        fail(f"the leg: {exc}")
    finally:
        if child is not None:
            try:
                os.write(hold_w, b"x")
            except OSError:
                pass
            os.close(hold_w)
            os.kill(child, 15)
            os.waitpid(child, 0)
        try:
            run([binary, "u", f"cg:{os.stat(cg).st_ino}"], check=False)
        except OSError:
            pass
        try:
            cg.rmdir()
        except OSError as exc:
            info(f"cgroup dir left behind: {exc}")
    return 1 if FAILURES else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--binary", default="/usr/local/bin/zyntralium", help="the installed zyntralium binary"
    )
    ap.add_argument(
        "--self-test", action="store_true", help="the rootless audit (no root, no kernel)"
    )
    ap.add_argument(
        "--suspend-mode",
        choices=("auto", "none", "freeze", "mem"),
        default="auto",
        help="auto (default): freeze through an RTC alarm, on bare metal only — a virtual "
        "host is never asked (two hosted runners hung); none: ask for no sleep; "
        "freeze/mem: a human run on a host known to resume (mem is the laptop witness)",
    )
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    verdict = live(args.binary, args.suspend_mode)
    print(
        f"Z34: VERDICT {'FAIL' if verdict else 'PASS'} "
        f"({len(FAILURES)} finding(s), {len(SKIPS)} skipped)"
    )
    return verdict


if __name__ == "__main__":
    sys.exit(main())

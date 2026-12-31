#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2027 rezky_nightky (oxyzenQ)
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# OS: Linux only — zyntralium is a Linux eBPF tool; no other OS is supported.
#
# night-cybermaster-3: the Kani shard runner — one compile per shard
# for the proofs lane's for-all tier.
#
# The tier used to be one matrix job per harness (63 jobs per push).
# The 2026-12-31 measurements on push 0ddb9ba closed that shape: the
# solver's whole work was 672 s (median 2 s per harness, eight heavy
# seats at 25-79 s) while every job paid about 40 s of checkout,
# toolchain, kani install and setup before its verdict, and the 63
# seats competed with every other workflow of the push for the
# account's runner slots — the jobs STARTED across ten minutes, so
# the lane read 11.4 minutes of wall for eleven minutes of work spread
# over forty-two minutes of runner. The shard shape keeps every property
# the matrix was built for (proofs.yml's header) and pays the compile
# once per shard.
#
# One source of truth: the harness list stays in
# .github/workflows/proofs.yml — the KANI_HARNESSES block the step hands
# this script (one "- name" row per line; "#" lines are commentary) —
# because the verifier gates (scripts/supermassive/verifier-*-gate.py)
# read the tier's roster from that file. Nothing is listed twice.
#
# Dealing law: rows are dealt round-robin by list index (row i lands in
# shard i mod SHARD_COUNT + 1), so the neighbouring seats of one family
# land in different shards and a heavy family spreads instead of
# stacking. SHARD_COUNT is the length of the workflow's own shard matrix
# (parsed, never a second constant to drift): a shard index the matrix
# does not list is refused, and a roster shorter than the matrix fails
# the empty shard instead of skipping it.
#
# Verdict law: ONE cargo kani invocation carries the shard's harnesses,
# so the crate compiles once; kani prints one verdict block per harness
# and exits non-zero when any fails, naming it. A harness that grinds
# holds its shard to the budget (KANI_SHARD_BUDGET seconds, the coreutils
# timeout the miri runner already rides) and that shard fails loudly
# while the others finish — the per-job ceiling the matrix gave each
# harness is now given to each shard. A shard dealt no harness fails
# the same way: an empty run must never read like a pass.
#
# Usage:
#   SHARD_INDEX=1 KANI_HARNESSES=... scripts/ci/kani-shard.sh
#       run shard 1 (CI's call; the shard count is the matrix's own length)
#   scripts/ci/kani-shard.sh --list
#       print every shard and its rows from the workflow's roster; run nothing
#   scripts/ci/kani-shard.sh --self-test
#       the dealing law's fixture matrix (no kani needed)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKFLOW="${REPO_ROOT}/.github/workflows/proofs.yml"
readonly BUDGET="${KANI_SHARD_BUDGET:-600}"

# workflow_rows: the roster from the workflow file — the rows of the
# KANI_HARNESSES block scalar, commentary and blank lines dropped.
workflow_rows() {
	awk '
		!armed && /KANI_HARNESSES: \|/ {
			match($0, /^[ ]*/)
			key = RLENGTH
			armed = 1
			next
		}
		armed {
			if ($0 ~ /^[ ]*$/) next
			match($0, /^[ ]*/)
			if (RLENGTH <= key) exit
			if ($0 ~ /^[ ]*#/) next
			sub(/^[ ]*- /, "")
			print
		}' "$WORKFLOW"
}

# env_rows: the same rows from the step's environment block.
env_rows() {
	sed -n '/^[[:space:]]*#/d;/^[[:space:]]*$/d;s/^[[:space:]]*- //p' <<<"${KANI_HARNESSES:-}"
}

# shard_count: the length of the kani job's shard matrix — the inline
# form (shard: [1, 2, 3]) or the row form (shard: then "- n" rows).
shard_count() {
	local inline
	inline="$(sed -n 's/^[[:space:]]*shard:[[:space:]]*\[\(.*\)\][[:space:]]*$/\1/p' "$WORKFLOW" | head -1)"
	if [ -n "$inline" ]; then
		printf '%s\n' "$inline" | tr ',' '\n' | grep -c .
		return
	fi
	awk '
		!armed && /^[[:space:]]*shard:[[:space:]]*$/ { armed = 1; next }
		armed {
			if ($0 ~ /^[[:space:]]*-[[:space:]]*[0-9]+[[:space:]]*$/) { n++; next }
			exit
		}
		END { print n + 0 }' "$WORKFLOW"
}

# shard_rows <index> <count>: the rows of one shard, read from stdin.
shard_rows() {
	local index="$1" count="$2" i=0 row
	while IFS= read -r row; do
		[ -n "$row" ] || continue
		[ "$((i % count))" -eq "$((index - 1))" ] && printf '%s\n' "$row"
		i=$((i + 1))
	done
}

all_rows() {
	if [ -n "${KANI_HARNESSES:-}" ]; then env_rows; else workflow_rows; fi
}

# run_shard <index> <count>: one kani invocation over the shard's rows.
run_shard() {
	local index="$1" count="$2" dealt=0 row
	local -a args=()
	while IFS= read -r row; do
		args+=(--harness "$row")
		dealt=$((dealt + 1))
		echo "  ${row}"
	done < <(shard_rows "$index" "$count" < <(all_rows))

	if [ "$dealt" -eq 0 ]; then
		echo "FAIL: shard ${index} of ${count} was dealt no harness — the roster is shorter than the shard count" >&2
		return 1
	fi
	echo "Kani shard ${index}/${count}: ${dealt} harnesses through one compile (budget ${BUDGET}s)"

	cd "${REPO_ROOT}/proofs"
	if command -v timeout >/dev/null 2>&1; then
		timeout --kill-after=30s "${BUDGET}" cargo kani --lib "${args[@]}"
	else
		echo "NOTE: coreutils timeout not found — the shard budget guard is off (the job's timeout-minutes remains the outer belt)" >&2
		cargo kani --lib "${args[@]}"
	fi
}

# list_shards: every shard's rows, from the workflow's own roster.
list_shards() {
	local count="${1:-$(shard_count)}" index total
	[ "$count" -ge 1 ] || {
		echo "FAIL: no shard matrix found in ${WORKFLOW}" >&2
		return 1
	}
	total="$(all_rows | wc -l)"
	echo "roster: ${total} harnesses, ${count} shards (round-robin by list index)"
	for ((index = 1; index <= count; index++)); do
		echo "shard ${index}/${count} ($(shard_rows "$index" "$count" < <(all_rows) | wc -l) rows):"
		shard_rows "$index" "$count" < <(all_rows) | sed 's/^/  /'
	done
}

# self_test: the dealing law over a synthetic roster — every row lands
# exactly once, shard sizes differ by at most one, neighbouring rows
# land in neighbouring shards, and an index past the roster is empty.
# expect <label> <got> <want>: one fixture, one verdict line.
expect() {
	local label="$1" got="$2" want="$3"
	if [ "$got" = "$want" ]; then
		passed=$((passed + 1))
		echo "  PASS  ${label}"
	else
		failed=$((failed + 1))
		echo "  FAIL  ${label} (got '${got}', want '${want}')"
	fi
}

self_test() {
	local tmp passed=0 failed=0 got i
	tmp="$(mktemp)"
	trap 'rm -rf "$tmp"' RETURN
	for ((i = 1; i <= 63; i++)); do printf 'harness_%02d\n' "$i"; done >"$tmp"

	expect "63 rows over 8 shards: the first shard holds 8" "$(shard_rows 1 8 <"$tmp" | wc -l)" 8
	expect "the last shard holds the remainder (7)" "$(shard_rows 8 8 <"$tmp" | wc -l)" 7
	got="$(for ((i = 1; i <= 8; i++)); do shard_rows "$i" 8 <"$tmp"; done)"
	expect "no row is dealt twice" "$(sort <<<"$got" | uniq -d | wc -l)" 0
	expect "every row is dealt (63 of 63)" "$(grep -c . <<<"$got")" 63
	expect "round-robin by list index (neighbours land apart)" "$(shard_rows 3 8 <"$tmp" | head -3 | tr '\n' ' ')" \
		"harness_03 harness_11 harness_19 "
	expect "an index past the shard count is empty (run_shard refuses it)" "$(shard_rows 4 3 <"$tmp" | wc -l)" 0
	expect "the workflow's shard matrix is read from the file" "$(shard_count)" 8

	echo "kani shard dealing matrix: ${passed} passed, ${failed} failed"
	[ "$failed" -eq 0 ]
}

case "${1:-}" in
--list)
	list_shards "${2:-8}"
	;;
--self-test)
	self_test
	;;
--help | -h)
	sed -n '/^# Usage:/,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
	;;
*)
	SHARD_INDEX="${SHARD_INDEX:-}"
	case "$SHARD_INDEX" in
	'' | *[!0-9]*)
		echo "FAIL: SHARD_INDEX must be an integer (got '${SHARD_INDEX}')" >&2
		exit 2
		;;
	esac
	SHARD_COUNT="$(shard_count)"
	if [ "$SHARD_COUNT" -lt 1 ] || [ "$SHARD_INDEX" -lt 1 ] || [ "$SHARD_INDEX" -gt "$SHARD_COUNT" ]; then
		echo "FAIL: SHARD_INDEX must sit in 1..SHARD_COUNT, the matrix's length (got index ${SHARD_INDEX}, matrix ${SHARD_COUNT})" >&2
		exit 2
	fi
	run_shard "$SHARD_INDEX" "$SHARD_COUNT"
	;;
esac

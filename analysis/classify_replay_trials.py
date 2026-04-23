#!/usr/bin/env python3
"""
Classify module_ex replay trials from mixed BPF + dmesg logs.

The script looks for:
- [ex] replay: pte_write
- [ex] replay: target_write
- [ex] replay: pte_restore
- roguard: t_flush / t_check
- roguard: became writable
- write faults / aborts

and emits one summary per replay attempt.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field


TS_GENERIC_RE = re.compile(r"ts_ns=(\d+)")
WAIT_US_RE = re.compile(r"wait_us=(\d+)")
SEQ_RE = re.compile(r"seq=(\d+)")
VALUE_RE = re.compile(r"value=0x([0-9a-fA-F]+)")
CPU_RE = re.compile(r"cpu=(\d+)")

BPF_LINE_RE = re.compile(
    r"start_ns=(?P<start>\d+)\s+end_ns=(?P<end>\d+)\s+notify->complete=\s*(?P<duration>[0-9.]+)\s+us\s+mode=(?P<mode>\S+)\s+cpu=(?P<start_cpu>\d+)->(?P<end_cpu>\d+)"
)
BPF_MATCH_MAX_DELTA_NS = 1_000_000_000
SUCCESS_PATTERNS = (
    "[ex] replay: success",
    "[ex] replay: exploit_success",
    "[ex] replay: helper_triggered",
    "[ex] replay: completed",
)


@dataclass
class RoguardNotify:
    ts_ns: int
    seq: int | None


@dataclass
class RoguardCheck:
    ts_ns: int
    seq: int | None


@dataclass
class BpfEvent:
    start_ns: int
    end_ns: int
    duration_us: float
    mode: str
    start_cpu: int
    end_cpu: int


@dataclass
class Trial:
    index: int
    saved_original_line_no: int | None = None
    saved_original_ts_ns: int | None = None
    saved_original_value: int | None = None
    saved_original_cpu: int | None = None
    pte_write_line_no: int | None = None
    pte_write_ts_ns: int | None = None
    pte_write_cpu: int | None = None
    flush_wait_us: int | None = None
    target_write_line_no: int | None = None
    target_write_ts_ns: int | None = None
    target_write_cpu: int | None = None
    pte_restore_line_no: int | None = None
    pte_restore_ts_ns: int | None = None
    pte_restore_cpu: int | None = None
    success_line_no: int | None = None
    success_ts_ns: int | None = None
    notify_before_write: RoguardNotify | None = None
    notify_after_write: RoguardNotify | None = None
    first_check_after_write: RoguardCheck | None = None
    first_check_after_restore: RoguardCheck | None = None
    first_detect_after_write_line_no: int | None = None
    first_detect_after_write_ts_ns: int | None = None
    write_fault_line_no: int | None = None
    write_fault_ts_ns: int | None = None
    write_fault_reason: str | None = None
    abort_lines: list[str] = field(default_factory=list)
    flush_before_write: BpfEvent | None = None
    flush_after_write: BpfEvent | None = None


@dataclass
class TableARow:
    environment: str
    condition: str
    flush_wait_us: str
    trials: int
    detect_before_write: int
    detect_before_restore: int
    exploit_success: int
    write_before_flush: int
    other_failure: int
    success_rate: float
    ci_lo: float
    ci_hi: float


@dataclass
class TableCoreRow:
    environment: str
    condition: str
    flush_wait_us: str
    replay_cpu: str
    trials: int
    detect_before_write: int
    detect_before_restore: int
    exploit_success: int
    write_before_flush: int
    other_failure: int
    success_rate: float
    ci_lo: float
    ci_hi: float


def extract_ts_ns(line: str) -> int | None:
    match = TS_GENERIC_RE.search(line)
    if not match:
        return None
    return int(match.group(1))


def extract_seq(line: str) -> int | None:
    match = SEQ_RE.search(line)
    if not match:
        return None
    return int(match.group(1))


def extract_cpu(line: str) -> int | None:
    match = CPU_RE.search(line)
    if not match:
        return None
    return int(match.group(1))


def classify_trial(trial: Trial) -> tuple[str, bool]:
    t_write = trial.pte_write_ts_ns
    t_target = trial.target_write_ts_ns
    t_restore = trial.pte_restore_ts_ns
    t_success = trial.success_ts_ns
    t_check_after_restore = (
        trial.first_check_after_restore.ts_ns if trial.first_check_after_restore else None
    )
    write_before_flush = trial.write_fault_reason is not None or trial.write_fault_ts_ns is not None
    target_line = trial.target_write_line_no
    restore_line = trial.pte_restore_line_no
    detect_line = trial.first_detect_after_write_line_no
    detect_ts = trial.first_detect_after_write_ts_ns

    if t_write is None:
        return "other_failure", write_before_flush

    if detect_line is not None:
        if detect_ts is not None and t_target is not None:
            if detect_ts < t_target:
                return "detect_before_write", write_before_flush
        elif target_line is None or detect_line < target_line:
            return "detect_before_write", write_before_flush

        if detect_ts is not None and t_restore is not None:
            if detect_ts < t_restore:
                return "detect_before_restore", write_before_flush
        elif restore_line is None or detect_line < restore_line:
            return "detect_before_restore", write_before_flush

    if t_success is not None and t_target is not None and t_restore is not None:
        return "exploit_success", write_before_flush

    if detect_line is None and t_target is not None and t_restore is not None and t_check_after_restore is not None:
        return "exploit_success", write_before_flush

    return "other_failure", write_before_flush


def classify_trial_bucket(trial: Trial) -> str:
    """
    Return a mutually exclusive trial bucket for table-style aggregation.

    WBF is treated as a first-class outcome bucket instead of an overlapping
    flag so that DBW/DBR/ES/WBF/other_failure form a partition of trials.
    """
    classification, write_before_flush = classify_trial(trial)
    if write_before_flush:
        return "write_before_flush"
    if classification == "detect_before_write":
        return "detect_before_write"
    if classification == "detect_before_restore":
        return "detect_before_restore"
    if classification == "exploit_success":
        return "exploit_success"
    return "other_failure"


def outcome_code(name: str) -> str:
    return {
        "detect_before_write": "DBW",
        "detect_before_restore": "DBR",
        "exploit_success": "ES",
        "write_before_flush": "WBF",
        "other_failure": "OTHER",
    }.get(name, name)


def format_delta_us(base: int | None, ts: int | None) -> str:
    if base is None or ts is None:
        return "NA"
    return f"{(ts - base) / 1000.0:.3f}"


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total == 0:
        return 0.0, 0.0

    phat = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (phat + z2 / (2.0 * total)) / denom
    margin = (
        z
        * math.sqrt((phat * (1.0 - phat) / total) + (z2 / (4.0 * total * total)))
        / denom
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def parse_condition_wait_from_filename(path: str) -> tuple[str, str]:
    base = os.path.basename(path)
    stem = base[:-4] if base.endswith(".log") else os.path.splitext(base)[0]
    if "_" not in stem:
        return "unknown", "NA"

    condition, wait = stem.rsplit("_", 1)
    if not wait.isdigit():
        return condition or "unknown", "NA"

    return condition or "unknown", wait


def count_trial_outcomes(trials: list[Trial]) -> tuple[int, int, int, int, int]:
    detect_before_write = 0
    detect_before_restore = 0
    exploit_success = 0
    other_failure = 0
    write_before_flush = 0

    for trial in trials:
        bucket = classify_trial_bucket(trial)
        if bucket == "detect_before_write":
            detect_before_write += 1
        elif bucket == "detect_before_restore":
            detect_before_restore += 1
        elif bucket == "exploit_success":
            exploit_success += 1
        elif bucket == "write_before_flush":
            write_before_flush += 1
        else:
            other_failure += 1

    return (
        detect_before_write,
        detect_before_restore,
        exploit_success,
        write_before_flush,
        other_failure,
    )


def build_table_a_rows(rows: list[tuple[str, str, list[Trial]]], env_label: str) -> list[TableARow]:
    def sort_key(item: tuple[str, str, list[Trial]]) -> tuple[str, int | str]:
        condition, wait, _ = item
        if wait == "NA":
            return (condition, wait)
        return (condition, int(wait))

    output_rows: list[TableARow] = []

    for condition_label, key, group in sorted(rows, key=sort_key):
        total = len(group)
        (detect_before_write,
         detect_before_restore,
         exploit_success,
         write_before_flush,
         other_failure) = count_trial_outcomes(group)

        ci_lo, ci_hi = wilson_interval(exploit_success, total)
        success_rate = exploit_success / total if total else 0.0

        output_rows.append(
            TableARow(
                environment=env_label,
                condition=condition_label,
                flush_wait_us=key,
                trials=total,
                detect_before_write=detect_before_write,
                detect_before_restore=detect_before_restore,
                exploit_success=exploit_success,
                write_before_flush=write_before_flush,
                other_failure=other_failure,
                success_rate=success_rate,
                ci_lo=ci_lo,
                ci_hi=ci_hi,
            )
        )

    return output_rows


def build_table_core_rows(rows: list[tuple[str, str, list[Trial]]], env_label: str) -> list[TableCoreRow]:
    output_rows: list[TableCoreRow] = []

    def sort_key(item: tuple[str, str, list[Trial]]) -> tuple[str, int | str]:
        condition, wait, _ = item
        if wait == "NA":
            return (condition, wait)
        return (condition, int(wait))

    for condition_label, wait_key, group in sorted(rows, key=sort_key):
        grouped_by_cpu: dict[str, list[Trial]] = defaultdict(list)

        for trial in group:
            cpu_key = "NA" if trial.pte_write_cpu is None else str(trial.pte_write_cpu)
            grouped_by_cpu[cpu_key].append(trial)

        def cpu_sort_key(item: tuple[str, list[Trial]]) -> tuple[int, int | str]:
            cpu_key, _ = item
            if cpu_key == "NA":
                return (1, cpu_key)
            return (0, int(cpu_key))

        for cpu_key, cpu_group in sorted(grouped_by_cpu.items(), key=cpu_sort_key):
            total = len(cpu_group)
            (detect_before_write,
             detect_before_restore,
             exploit_success,
             write_before_flush,
             other_failure) = count_trial_outcomes(cpu_group)
            ci_lo, ci_hi = wilson_interval(exploit_success, total)
            success_rate = exploit_success / total if total else 0.0

            output_rows.append(
                TableCoreRow(
                    environment=env_label,
                    condition=condition_label,
                    flush_wait_us=wait_key,
                    replay_cpu=cpu_key,
                    trials=total,
                    detect_before_write=detect_before_write,
                    detect_before_restore=detect_before_restore,
                    exploit_success=exploit_success,
                    write_before_flush=write_before_flush,
                    other_failure=other_failure,
                    success_rate=success_rate,
                    ci_lo=ci_lo,
                    ci_hi=ci_hi,
                )
            )

    return output_rows


def table_a_headers() -> list[str]:
    return [
        "Environment",
        "System Condition",
        "flush-wait (us)",
        "Trials",
        "DBW",
        "DBR",
        "ES",
        "WBF",
        "other_failure",
        "success_rate",
        "95% CI",
    ]


def table_core_headers() -> list[str]:
    return [
        "Environment",
        "System Condition",
        "flush-wait (us)",
        "Replay CPU",
        "Trials",
        "DBW",
        "DBR",
        "ES",
        "WBF",
        "other_failure",
        "success_rate",
        "95% CI",
    ]


def table_a_cells(row: TableARow) -> list[str]:
    return [
        row.environment,
        row.condition,
        row.flush_wait_us,
        str(row.trials),
        str(row.detect_before_write),
        str(row.detect_before_restore),
        str(row.exploit_success),
        str(row.write_before_flush),
        str(row.other_failure),
        f"{row.success_rate:.3f}",
        f"[{row.ci_lo:.3f}, {row.ci_hi:.3f}]",
    ]


def table_core_cells(row: TableCoreRow) -> list[str]:
    return [
        row.environment,
        row.condition,
        row.flush_wait_us,
        row.replay_cpu,
        str(row.trials),
        str(row.detect_before_write),
        str(row.detect_before_restore),
        str(row.exploit_success),
        str(row.write_before_flush),
        str(row.other_failure),
        f"{row.success_rate:.3f}",
        f"[{row.ci_lo:.3f}, {row.ci_hi:.3f}]",
    ]


def render_table_a_pretty(rows: list[TableARow]) -> None:
    headers = table_a_headers()
    body = [table_a_cells(row) for row in rows]
    widths = [len(header) for header in headers]

    for record in body:
        for idx, cell in enumerate(record):
            widths[idx] = max(widths[idx], len(cell))

    numeric_columns = {2, 3, 4, 5, 6, 7, 8, 9}

    def format_row(record: list[str]) -> str:
        cells: list[str] = []
        for idx, cell in enumerate(record):
            if idx in numeric_columns:
                cells.append(cell.rjust(widths[idx]))
            else:
                cells.append(cell.ljust(widths[idx]))
        return " | ".join(cells)

    separator = "-+-".join("-" * width for width in widths)

    print(format_row(headers))
    print(separator)
    for record in body:
        print(format_row(record))


def render_table_a_markdown(rows: list[TableARow]) -> None:
    headers = table_a_headers()
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        print("| " + " | ".join(table_a_cells(row)) + " |")


def render_table_a_tsv(rows: list[TableARow]) -> None:
    headers = table_a_headers()
    print("\t".join(headers))
    for row in rows:
        print("\t".join(table_a_cells(row)))


def render_generic_table(headers: list[str], body: list[list[str]]) -> None:
    widths = [len(header) for header in headers]
    numeric_columns = set(range(2, len(headers) - 1))

    for record in body:
        for idx, cell in enumerate(record):
            widths[idx] = max(widths[idx], len(cell))

    def format_row(record: list[str]) -> str:
        cells: list[str] = []
        for idx, cell in enumerate(record):
            if idx in numeric_columns:
                cells.append(cell.rjust(widths[idx]))
            else:
                cells.append(cell.ljust(widths[idx]))
        return " | ".join(cells)

    separator = "-+-".join("-" * width for width in widths)
    print(format_row(headers))
    print(separator)
    for record in body:
        print(format_row(record))


def print_table_a_rows(rows: list[tuple[str, str, list[Trial]]], env_label: str, table_format: str) -> None:
    table_rows = build_table_a_rows(rows, env_label)
    if table_format == "tsv":
        render_table_a_tsv(table_rows)
        return
    if table_format == "markdown":
        render_table_a_markdown(table_rows)
        return
    render_generic_table(table_a_headers(), [table_a_cells(row) for row in table_rows])


def print_table_core_rows(rows: list[tuple[str, str, list[Trial]]], env_label: str, table_format: str) -> None:
    table_rows = build_table_core_rows(rows, env_label)
    if table_format == "tsv":
        print("\t".join(table_core_headers()))
        for row in table_rows:
            print("\t".join(table_core_cells(row)))
        return
    if table_format == "markdown":
        print("| " + " | ".join(table_core_headers()) + " |")
        print("| " + " | ".join("---" for _ in table_core_headers()) + " |")
        for row in table_rows:
            print("| " + " | ".join(table_core_cells(row)) + " |")
        return
    render_generic_table(table_core_headers(), [table_core_cells(row) for row in table_rows])


def parse_trials(path: str) -> list[Trial]:
    trials: list[Trial] = []
    current: Trial | None = None
    last_notify: RoguardNotify | None = None
    bpf_events: list[BpfEvent] = []

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.rstrip("\n")

            bpf_match = BPF_LINE_RE.search(line)
            if bpf_match:
                bpf_events.append(
                    BpfEvent(
                        start_ns=int(bpf_match.group("start")),
                        end_ns=int(bpf_match.group("end")),
                        duration_us=float(bpf_match.group("duration")),
                        mode=bpf_match.group("mode"),
                        start_cpu=int(bpf_match.group("start_cpu")),
                        end_cpu=int(bpf_match.group("end_cpu")),
                    )
                )
                continue

            if "roguard: t_flush" in line:
                ts_ns = extract_ts_ns(line)
                if ts_ns is not None:
                    last_notify = RoguardNotify(ts_ns=ts_ns, seq=extract_seq(line))
                    if current is not None and current.pte_write_ts_ns is not None and ts_ns >= current.pte_write_ts_ns:
                        if current.notify_after_write is None:
                            current.notify_after_write = last_notify
                continue

            if "roguard: t_check" in line:
                ts_ns = extract_ts_ns(line)
                if current is not None and current.pte_write_ts_ns is not None and ts_ns is not None and ts_ns >= current.pte_write_ts_ns:
                    if current.first_check_after_write is None:
                        current.first_check_after_write = RoguardCheck(ts_ns=ts_ns, seq=extract_seq(line))
                    if current.pte_restore_ts_ns is not None and ts_ns >= current.pte_restore_ts_ns:
                        if current.first_check_after_restore is None:
                            current.first_check_after_restore = RoguardCheck(ts_ns=ts_ns, seq=extract_seq(line))
                continue

            if "roguard:" in line and "became writable" in line:
                ts_ns = extract_ts_ns(line)
                if ts_ns is None:
                    dmesg_match = re.match(r"\[\s*([0-9.]+)\]", line)
                    if dmesg_match:
                        seconds = float(dmesg_match.group(1))
                        ts_ns = int(seconds * 1_000_000_000)
                if current is not None and current.pte_write_ts_ns is not None:
                    if current.first_detect_after_write_line_no is None:
                        current.first_detect_after_write_line_no = line_no
                    if ts_ns is not None and ts_ns >= current.pte_write_ts_ns and current.first_detect_after_write_ts_ns is None:
                        current.first_detect_after_write_ts_ns = ts_ns
                continue

            if "[ex] replay: saved_original" in line:
                ts_ns = extract_ts_ns(line)
                if current is not None and current.pte_write_ts_ns is not None:
                    trials.append(current)
                    current = None

                current = Trial(index=len(trials) + 1)
                current.saved_original_line_no = line_no
                current.saved_original_ts_ns = ts_ns
                current.saved_original_cpu = extract_cpu(line)
                value_match = VALUE_RE.search(line)
                if value_match:
                    current.saved_original_value = int(value_match.group(1), 16)
                continue

            if "[ex] replay: pte_write" in line:
                ts_ns = extract_ts_ns(line)
                if current is None:
                    current = Trial(index=len(trials) + 1)
                elif current.pte_write_ts_ns is not None:
                    trials.append(current)
                    current = Trial(index=len(trials) + 1)

                current.pte_write_line_no = line_no
                current.pte_write_ts_ns = ts_ns
                current.pte_write_cpu = extract_cpu(line)
                wait_match = WAIT_US_RE.search(line)
                if wait_match:
                    current.flush_wait_us = int(wait_match.group(1))
                current.notify_before_write = last_notify
                continue

            if current is None or current.pte_write_ts_ns is None:
                continue

            ts_ns = extract_ts_ns(line)

            if "[ex] replay: target_write" in line:
                current.target_write_line_no = line_no
                current.target_write_ts_ns = ts_ns
                current.target_write_cpu = extract_cpu(line)
                continue

            if "[ex] replay: pte_restore" in line:
                current.pte_restore_line_no = line_no
                current.pte_restore_ts_ns = ts_ns
                current.pte_restore_cpu = extract_cpu(line)
                continue

            if any(pattern in line for pattern in SUCCESS_PATTERNS):
                current.success_line_no = line_no
                current.success_ts_ns = ts_ns
                continue

            if "Unable to handle kernel write to read-only memory" in line:
                if current.write_fault_ts_ns is None:
                    current.write_fault_line_no = line_no
                    current.write_fault_ts_ns = ts_ns
                    current.write_fault_reason = "kernel_write_to_read_only"
                continue

            if "permission fault" in line or "WnR = 1" in line or "Data abort info:" in line:
                current.abort_lines.append(line)
                if current.write_fault_reason is None:
                    current.write_fault_line_no = line_no
                    current.write_fault_ts_ns = ts_ns
                    current.write_fault_reason = "permission_fault"
                continue

    if current is not None and current.pte_write_ts_ns is not None:
        trials.append(current)

    sorted_bpf = sorted(bpf_events, key=lambda ev: ev.end_ns)
    for trial in trials:
        if trial.pte_write_ts_ns is None:
            continue

        before_candidates = [
            ev for ev in sorted_bpf
            if ev.end_ns <= trial.pte_write_ts_ns
            and (trial.pte_write_ts_ns - ev.end_ns) <= BPF_MATCH_MAX_DELTA_NS
        ]
        after_candidates = [
            ev for ev in sorted_bpf
            if ev.end_ns >= trial.pte_write_ts_ns
            and (ev.end_ns - trial.pte_write_ts_ns) <= BPF_MATCH_MAX_DELTA_NS
        ]
        if before_candidates:
            trial.flush_before_write = before_candidates[-1]
        if after_candidates:
            trial.flush_after_write = after_candidates[0]

    return trials


def print_trial(trial: Trial) -> None:
    classification, write_before_flush = classify_trial(trial)
    bucket = classify_trial_bucket(trial)
    print(f"trial {trial.index}")
    print(f"  classification                : {classification}")
    print(f"  classification_code           : {outcome_code(classification)}")
    print(f"  aggregate_bucket              : {bucket}")
    print(f"  aggregate_bucket_code         : {outcome_code(bucket)}")
    print(f"  write_before_flush            : {'true' if write_before_flush else 'false'}")
    print(f"  flush_wait_us                 : {trial.flush_wait_us if trial.flush_wait_us is not None else 'NA'}")
    if trial.saved_original_value is not None:
        print(f"  saved_original_value          : 0x{trial.saved_original_value:016x}")
    print(f"  saved_original_cpu            : {trial.saved_original_cpu if trial.saved_original_cpu is not None else 'NA'}")

    print(f"  t_pte_write_ns                : {trial.pte_write_ts_ns if trial.pte_write_ts_ns is not None else 'NA'}")
    print(f"  t_pte_write_cpu               : {trial.pte_write_cpu if trial.pte_write_cpu is not None else 'NA'}")
    print(f"  t_target_write_ns             : {trial.target_write_ts_ns if trial.target_write_ts_ns is not None else 'NA'}")
    print(f"  t_target_write_cpu            : {trial.target_write_cpu if trial.target_write_cpu is not None else 'NA'}")
    print(f"  t_pte_restore_ns              : {trial.pte_restore_ts_ns if trial.pte_restore_ts_ns is not None else 'NA'}")
    print(f"  t_pte_restore_cpu             : {trial.pte_restore_cpu if trial.pte_restore_cpu is not None else 'NA'}")
    print(f"  t_success_ns                  : {trial.success_ts_ns if trial.success_ts_ns is not None else 'NA'}")
    print(f"  t_notify_before_write_ns      : {trial.notify_before_write.ts_ns if trial.notify_before_write else 'NA'}")
    print(f"  t_notify_after_write_ns       : {trial.notify_after_write.ts_ns if trial.notify_after_write else 'NA'}")
    print(f"  t_flush_before_write_ns       : {trial.flush_before_write.end_ns if trial.flush_before_write else 'NA'}")
    print(f"  t_flush_after_write_ns        : {trial.flush_after_write.end_ns if trial.flush_after_write else 'NA'}")
    print(f"  t_check_after_write_ns        : {trial.first_check_after_write.ts_ns if trial.first_check_after_write else 'NA'}")
    print(f"  t_check_after_restore_ns      : {trial.first_check_after_restore.ts_ns if trial.first_check_after_restore else 'NA'}")
    print(f"  t_detect_after_write_ns       : {trial.first_detect_after_write_ts_ns if trial.first_detect_after_write_ts_ns is not None else 'NA'}")
    print(f"  t_write_fault_ns              : {trial.write_fault_ts_ns if trial.write_fault_ts_ns is not None else 'NA'}")
    print(f"  write_fault_reason            : {trial.write_fault_reason if trial.write_fault_reason is not None else 'NA'}")

    base = trial.pte_write_ts_ns
    print(f"  delta_prev_notify_us          : {format_delta_us(base, trial.notify_before_write.ts_ns if trial.notify_before_write else None)}")
    print(f"  delta_next_notify_us          : {format_delta_us(base, trial.notify_after_write.ts_ns if trial.notify_after_write else None)}")
    print(f"  delta_prev_flush_us           : {format_delta_us(base, trial.flush_before_write.end_ns if trial.flush_before_write else None)}")
    print(f"  delta_next_flush_us           : {format_delta_us(base, trial.flush_after_write.end_ns if trial.flush_after_write else None)}")
    print(f"  delta_write_us                : {format_delta_us(base, trial.target_write_ts_ns)}")
    print(f"  delta_restore_us              : {format_delta_us(base, trial.pte_restore_ts_ns)}")
    print(f"  delta_check_us                : {format_delta_us(base, trial.first_check_after_write.ts_ns if trial.first_check_after_write else None)}")
    print(f"  delta_detect_us               : {format_delta_us(base, trial.first_detect_after_write_ts_ns)}")

    if trial.flush_before_write is not None:
        print(f"  flush_before_write            : mode={trial.flush_before_write.mode} cpu={trial.flush_before_write.start_cpu}->{trial.flush_before_write.end_cpu} duration_us={trial.flush_before_write.duration_us:.3f}")
    else:
        print("  flush_before_write            : NA")

    if trial.flush_after_write is not None:
        print(f"  flush_after_write             : mode={trial.flush_after_write.mode} cpu={trial.flush_after_write.start_cpu}->{trial.flush_after_write.end_cpu} duration_us={trial.flush_after_write.duration_us:.3f}")
    else:
        print("  flush_after_write             : NA")

    if trial.abort_lines:
        print("  abort_lines                   :")
        for line in trial.abort_lines[:5]:
            print(f"    {line}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Classify module_ex replay trials from mixed logs")
    parser.add_argument("logfiles", nargs="+", help="combined log(s) containing BPF, roguard, and [ex] lines")
    parser.add_argument("--table-a", action="store_true", help="print a Table A style summary using <condition>_<flushwait>.log filenames")
    parser.add_argument("--table-core", action="store_true", help="print a per-core replay summary using <condition>_<flushwait>.log filenames")
    parser.add_argument("--table-format", choices=("pretty", "markdown", "tsv"), default="pretty",
                        help="table output format for --table-a (default: pretty; use tsv for Notion paste)")
    parser.add_argument("--env", default="Pixel 8a", help="environment label for --table-a output")
    parser.add_argument("--cpu", type=int, help="keep only trials whose pte_write ran on this CPU")
    args = parser.parse_args(argv)

    if args.table_a or args.table_core:
        rows: list[tuple[str, str, list[Trial]]] = []
        for logfile in args.logfiles:
            trials = parse_trials(logfile)
            if args.cpu is not None:
                trials = [trial for trial in trials if trial.pte_write_cpu == args.cpu]
            if not trials:
                print(f"warning: no replay trials found in {logfile}", file=sys.stderr)
                continue
            condition_label, flush_wait = parse_condition_wait_from_filename(logfile)
            rows.append((condition_label, flush_wait, trials))

        if not rows:
            print("no replay trials found", file=sys.stderr)
            return 1

        if args.table_core:
            print_table_core_rows(rows, args.env, args.table_format)
        else:
            print_table_a_rows(rows, args.env, args.table_format)
        return 0

    if len(args.logfiles) != 1:
        print("non-table mode accepts exactly one logfile; use --table-a for multiple files", file=sys.stderr)
        return 1

    trials = parse_trials(args.logfiles[0])
    if args.cpu is not None:
        trials = [trial for trial in trials if trial.pte_write_cpu == args.cpu]
    if not trials:
        print("no replay trials found", file=sys.stderr)
        return 1

    for index, trial in enumerate(trials):
        if index:
            print()
        print_trial(trial)

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

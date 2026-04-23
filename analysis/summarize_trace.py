#!/usr/bin/env python3
"""
Summarize roguard_tlb_trace_loader output.

Example:
  python3 summarize_trace.py --mode local_all local_all.log
  python3 summarize_trace.py --mode local_all --max-us 10000 local_all.log
"""

from __future__ import annotations

import argparse
import math
import re
import statistics
import sys
from dataclasses import dataclass


LINE_RE = re.compile(
    r"notify->complete=\s*(?P<duration>[0-9.]+)\s+us\s+mode=(?P<mode>\S+)"
)
CPU_RE = re.compile(r"cpu=(?P<start>\d+)->(?P<end>\d+)")
START_NS_RE = re.compile(r"start_ns=(?P<start_ns>\d+)")
END_NS_RE = re.compile(r"end_ns=(?P<end_ns>\d+)")

U64_WRAP_US = (2**64 - 1) / 1000.0


@dataclass
class ParseStats:
    total_lines: int = 0
    matched_lines: int = 0
    mode_filtered: int = 0
    malformed_lines: int = 0
    dropped_wraparound: int = 0
    dropped_nonfinite: int = 0
    dropped_above_max: int = 0
    cpu_filtered: int = 0


@dataclass
class TraceEvent:
    duration_us: float
    mode: str
    start_cpu: int
    end_cpu: int
    start_ns: int | None
    end_ns: int | None


def percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        raise ValueError("percentile() requires at least one value")
    if q <= 0:
        return sorted_values[0]
    if q >= 100:
        return sorted_values[-1]

    pos = (len(sorted_values) - 1) * (q / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_values[lo]

    frac = pos - lo
    return sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac


def should_drop_wraparound(value_us: float, tolerance_us: float = 1.0) -> bool:
    return value_us >= U64_WRAP_US - tolerance_us


def parse_file(path: str, mode: str | None, cpu: int | None, max_us: float | None) -> tuple[list[TraceEvent], ParseStats]:
    events: list[TraceEvent] = []
    stats = ParseStats()

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            stats.total_lines += 1
            line = raw_line.rstrip("\n")
            match = LINE_RE.search(line)
            if not match:
                continue

            stats.matched_lines += 1
            line_mode = match.group("mode")
            if mode is not None and line_mode != mode:
                stats.mode_filtered += 1
                continue

            cpu_match = CPU_RE.search(line)
            if not cpu_match:
                stats.malformed_lines += 1
                continue
            start_cpu = int(cpu_match.group("start"))
            end_cpu = int(cpu_match.group("end"))

            if cpu is not None:
                if start_cpu != cpu and end_cpu != cpu:
                    stats.cpu_filtered += 1
                    continue

            start_ns_match = START_NS_RE.search(line)
            end_ns_match = END_NS_RE.search(line)

            try:
                value_us = float(match.group("duration"))
            except ValueError:
                stats.malformed_lines += 1
                continue

            if not math.isfinite(value_us):
                stats.dropped_nonfinite += 1
                continue

            if should_drop_wraparound(value_us):
                stats.dropped_wraparound += 1
                continue

            if max_us is not None and value_us > max_us:
                stats.dropped_above_max += 1
                continue

            events.append(
                TraceEvent(
                    duration_us=value_us,
                    mode=line_mode,
                    start_cpu=start_cpu,
                    end_cpu=end_cpu,
                    start_ns=int(start_ns_match.group("start_ns")) if start_ns_match else None,
                    end_ns=int(end_ns_match.group("end_ns")) if end_ns_match else None,
                )
            )

    return events, stats


def print_percentile_block(prefix: str, sorted_values: list[float], cutoff_percentile: float) -> None:
    mean_us = statistics.fmean(sorted_values)
    stdev_us = statistics.stdev(sorted_values) if len(sorted_values) > 1 else 0.0
    p10 = percentile(sorted_values, 10.0)
    p50 = percentile(sorted_values, 50.0)
    p80 = percentile(sorted_values, 80.0)
    p90 = percentile(sorted_values, 90.0)
    p95 = percentile(sorted_values, 95.0)
    p99 = percentile(sorted_values, 99.0)
    cutoff = percentile(sorted_values, cutoff_percentile)
    kept_top = sum(1 for v in sorted_values if v >= cutoff)
    kept_bottom = sum(1 for v in sorted_values if v <= cutoff)

    print(f"mean_{prefix}_us       : {mean_us:.3f}")
    print(f"stdev_{prefix}_us      : {stdev_us:.3f}")
    print(f"min_{prefix}_us        : {sorted_values[0]:.3f}")
    print(f"p10_{prefix}_us        : {p10:.3f}")
    print(f"p50_{prefix}_us        : {p50:.3f}")
    print(f"p80_{prefix}_us        : {p80:.3f}")
    print(f"p90_{prefix}_us        : {p90:.3f}")
    print(f"p95_{prefix}_us        : {p95:.3f}")
    print(f"p99_{prefix}_us        : {p99:.3f}")
    print(f"max_{prefix}_us        : {sorted_values[-1]:.3f}")
    print(f"central80_{prefix}_us  : [{p10:.3f}, {p90:.3f}]")
    print(f"cutoff_p{cutoff_percentile:g}_{prefix}_us : {cutoff:.3f}")
    print(f"samples_le_{prefix}_cutoff : {kept_bottom}")
    print(f"samples_ge_{prefix}_cutoff : {kept_top}")


def compute_gap_us(events: list[TraceEvent], field: str) -> list[float]:
    if field == "start":
        timestamps = [event.start_ns for event in events if event.start_ns is not None]
    else:
        timestamps = [event.end_ns for event in events if event.end_ns is not None]

    if len(timestamps) < 2:
        return []

    timestamps = sorted(timestamps)
    return [(timestamps[i] - timestamps[i - 1]) / 1000.0 for i in range(1, len(timestamps))]


def print_summary(events: list[TraceEvent], stats: ParseStats, label: str,
                  cutoff_percentile: float, interval_field: str | None) -> None:
    if not events:
        print(f"mode                 : {label}")
        print("kept_samples         : 0")
        print("error                : no valid samples after filtering")
        return

    values_sorted = sorted(event.duration_us for event in events)

    print(f"mode                 : {label}")
    print(f"total_lines          : {stats.total_lines}")
    print(f"matched_lines        : {stats.matched_lines}")
    print(f"mode_filtered        : {stats.mode_filtered}")
    print(f"cpu_filtered         : {stats.cpu_filtered}")
    print(f"kept_samples         : {len(events)}")
    print(f"dropped_wraparound   : {stats.dropped_wraparound}")
    print(f"dropped_nonfinite    : {stats.dropped_nonfinite}")
    print(f"dropped_above_max    : {stats.dropped_above_max}")
    print_percentile_block("duration", values_sorted, cutoff_percentile)

    if interval_field is not None:
        gap_us = compute_gap_us(events, interval_field)
        print(f"interval_anchor      : {interval_field}_ns")
        print(f"interval_samples     : {len(gap_us)}")
        if gap_us:
            print_percentile_block("gap", sorted(gap_us), cutoff_percentile)
        else:
            print("error_gap            : not enough timestamped events for interval analysis")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Summarize roguard_tlb_trace_loader output")
    parser.add_argument("logfile", help="trace log file from roguard_tlb_trace_loader")
    parser.add_argument("--mode", help="mode to keep, e.g. local_all, all, range")
    parser.add_argument("--cpu", type=int, help="keep only events that started or ended on this CPU")
    parser.add_argument(
        "--max-us",
        type=float,
        default=1_000_000.0,
        help="drop samples above this threshold in microseconds (default: 1000000)",
    )
    parser.add_argument(
        "--no-max-filter",
        action="store_true",
        help="disable the max-us filter",
    )
    parser.add_argument(
        "--cutoff-percentile",
        type=float,
        default=80.0,
        help="report this percentile cutoff as the threshold value (default: 80)",
    )
    parser.add_argument(
        "--interval-field",
        choices=("start", "end"),
        help="also report inter-event gaps using sorted start_ns or end_ns timestamps",
    )
    args = parser.parse_args(argv)

    max_us = None if args.no_max_filter else args.max_us
    events, stats = parse_file(args.logfile, args.mode, args.cpu, max_us)
    label = args.mode or "all-modes"
    if args.cpu is not None:
        label = f"{label}, cpu={args.cpu}"
    print_summary(events, stats, label, args.cutoff_percentile, args.interval_field)
    return 0 if events else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""
Summarize roguard_tlb_trace_loader output grouped by CPU.

Examples:
  python3 summarize_trace_by_cpu.py local_all.log
  python3 summarize_trace_by_cpu.py --mode local_all local_all.log
  python3 summarize_trace_by_cpu.py --mode local_all --table-format tsv local_all.log
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass

from summarize_trace import TraceEvent, compute_gap_us, parse_file, percentile


@dataclass
class CpuSummary:
    cpu: int
    samples: int
    interval_samples: int
    mean_duration_us: float
    p50_duration_us: float
    p80_duration_us: float
    p90_duration_us: float
    mean_gap_us: float | None
    p50_gap_us: float | None
    p80_gap_us: float | None
    p90_gap_us: float | None


def mean(values: list[float]) -> float:
    return sum(values) / len(values)


def build_summaries(events: list[TraceEvent], interval_field: str) -> list[CpuSummary]:
    grouped: dict[int, list[TraceEvent]] = {}

    for event in events:
        grouped.setdefault(event.start_cpu, []).append(event)

    summaries: list[CpuSummary] = []

    for cpu, cpu_events in sorted(grouped.items()):
        durations = sorted(event.duration_us for event in cpu_events)
        gaps = sorted(compute_gap_us(cpu_events, interval_field))

        summaries.append(
            CpuSummary(
                cpu=cpu,
                samples=len(cpu_events),
                interval_samples=len(gaps),
                mean_duration_us=mean(durations),
                p50_duration_us=percentile(durations, 50),
                p80_duration_us=percentile(durations, 80),
                p90_duration_us=percentile(durations, 90),
                mean_gap_us=mean(gaps) if gaps else None,
                p50_gap_us=percentile(gaps, 50) if gaps else None,
                p80_gap_us=percentile(gaps, 80) if gaps else None,
                p90_gap_us=percentile(gaps, 90) if gaps else None,
            )
        )

    return summaries


def headers() -> list[str]:
    return [
        "CPU",
        "Samples",
        "Gap Samples",
        "Mean Duration (us)",
        "P50 Duration (us)",
        "P80 Duration (us)",
        "P90 Duration (us)",
        "Mean Gap (us)",
        "P50 Gap (us)",
        "P80 Gap (us)",
        "P90 Gap (us)",
    ]


def cells(row: CpuSummary) -> list[str]:
    def fmt(value: float | None) -> str:
        return "NA" if value is None else f"{value:.3f}"

    return [
        str(row.cpu),
        str(row.samples),
        str(row.interval_samples),
        fmt(row.mean_duration_us),
        fmt(row.p50_duration_us),
        fmt(row.p80_duration_us),
        fmt(row.p90_duration_us),
        fmt(row.mean_gap_us),
        fmt(row.p50_gap_us),
        fmt(row.p80_gap_us),
        fmt(row.p90_gap_us),
    ]


def render_pretty(rows: list[CpuSummary]) -> None:
    hdrs = headers()
    body = [cells(row) for row in rows]
    widths = [len(header) for header in hdrs]

    for record in body:
        for idx, cell in enumerate(record):
            widths[idx] = max(widths[idx], len(cell))

    def fmt_row(record: list[str]) -> str:
        out: list[str] = []
        for idx, cell in enumerate(record):
            if idx == 0:
                out.append(cell.ljust(widths[idx]))
            else:
                out.append(cell.rjust(widths[idx]))
        return " | ".join(out)

    separator = "-+-".join("-" * width for width in widths)
    print(fmt_row(hdrs))
    print(separator)
    for record in body:
        print(fmt_row(record))


def render_markdown(rows: list[CpuSummary]) -> None:
    hdrs = headers()
    print("| " + " | ".join(hdrs) + " |")
    print("| " + " | ".join("---" for _ in hdrs) + " |")
    for row in rows:
        print("| " + " | ".join(cells(row)) + " |")


def render_tsv(rows: list[CpuSummary]) -> None:
    hdrs = headers()
    print("\t".join(hdrs))
    for row in rows:
        print("\t".join(cells(row)))


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize roguard_tlb_trace_loader output grouped by CPU")
    parser.add_argument("logfile", help="trace log file from roguard_tlb_trace_loader")
    parser.add_argument("--mode", default="local_all", help="mode to keep (default: local_all)")
    parser.add_argument("--interval-field", choices=("start", "end"), default="end",
                        help="timestamp to use for inter-event gaps (default: end)")
    parser.add_argument("--max-us", type=float, default=1_000_000.0,
                        help="drop samples above this threshold in microseconds (default: 1000000)")
    parser.add_argument("--no-max-filter", action="store_true",
                        help="disable the max-us filter")
    parser.add_argument("--table-format", choices=("pretty", "markdown", "tsv"), default="pretty",
                        help="output format (default: pretty)")
    args = parser.parse_args()

    max_us = None if args.no_max_filter else args.max_us
    events, stats = parse_file(args.logfile, args.mode, None, max_us)
    if not events:
        print(f"mode                 : {args.mode}")
        print(f"matched_lines        : {stats.matched_lines}")
        print("error                : no valid events after filtering")
        return 1

    summaries = build_summaries(events, args.interval_field)
    if args.table_format == "tsv":
        render_tsv(summaries)
    elif args.table_format == "markdown":
        render_markdown(summaries)
    else:
        render_pretty(summaries)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

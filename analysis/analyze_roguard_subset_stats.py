#!/usr/bin/env python3
from __future__ import annotations

import argparse
import math
import statistics
from dataclasses import dataclass

from analyze_practical_logs import parse_log


@dataclass
class BenchStats:
    benchmark: str
    unit: str
    mean: float
    geomean: float
    median: float
    runs: int


@dataclass
class CompareStats:
    benchmark: str
    unit: str
    baseline_mean: float
    baseline_geomean: float
    baseline_median: float
    comparison_mean: float
    comparison_geomean: float
    comparison_median: float
    mean_delta_pct: float
    geomean_delta_pct: float
    median_delta_pct: float
    baseline_runs: int
    comparison_runs: int


BENCHMARK_ORDER = (
    "lat_syscall null",
    "lat_syscall read",
    "lat_syscall write",
    "lat_syscall open",
    "lat_syscall stat",
    "lat_syscall fstat",
    "lat_proc fork",
    "lat_proc exec",
    "lat_proc shell",
    "lat_ctx (2 procs)",
    "lat_ctx (4 procs)",
    "lat_ctx (8 procs)",
    "lat_ctx (16 procs)",
    "lat_ctx (32 procs)",
    "lat_mmap 512k",
    "lat_mmap 1m",
    "lat_pagefault",
    "lat_pipe",
    "lat_unix",
)


def arithmetic_mean(values: list[float]) -> float:
    return float(statistics.fmean(values))


def geometric_mean(values: list[float]) -> float:
    if not values:
        raise ValueError("geometric mean requires at least one value")
    if any(v <= 0 for v in values):
        raise ValueError("geometric mean requires positive values")
    return math.exp(sum(math.log(v) for v in values) / len(values))


def delta_pct(baseline: float, comparison: float) -> float:
    if baseline == 0:
        return 0.0
    return ((comparison - baseline) / baseline) * 100.0


def flatten_benchmarks(path: str) -> dict[str, tuple[str, list[float]]]:
    scalar_runs, scalar_units, ctx_runs, _ = parse_log(path)
    flat: dict[str, tuple[str, list[float]]] = {}

    for benchmark, runs in scalar_runs.items():
        flat[benchmark] = (scalar_units.get(benchmark, "value"), runs)

    ctx_key = "lat_ctx -s 0 2 4 8 16 32"
    if ctx_key in ctx_runs:
        per_proc: dict[str, list[float]] = {}
        for run in ctx_runs[ctx_key]:
            for proc_count, value in run.items():
                per_proc.setdefault(proc_count, []).append(value)
        for proc_count, runs in per_proc.items():
            flat[f"lat_ctx ({proc_count} procs)"] = ("us", runs)

    return flat


def compute_stats(flat: dict[str, tuple[str, list[float]]]) -> list[BenchStats]:
    rows: list[BenchStats] = []

    for benchmark, (unit, runs) in flat.items():
        if not runs:
            continue
        rows.append(
            BenchStats(
                benchmark=benchmark,
                unit=unit,
                mean=arithmetic_mean(runs),
                geomean=geometric_mean(runs),
                median=float(statistics.median(runs)),
                runs=len(runs),
            )
        )

    return sort_rows(rows)


def compute_compare(
    baseline_flat: dict[str, tuple[str, list[float]]],
    comparison_flat: dict[str, tuple[str, list[float]]],
) -> list[CompareStats]:
    rows: list[CompareStats] = []
    common = set(baseline_flat) & set(comparison_flat)

    for benchmark in common:
        baseline_unit, baseline_runs = baseline_flat[benchmark]
        comparison_unit, comparison_runs = comparison_flat[benchmark]
        unit = baseline_unit or comparison_unit or "value"
        rows.append(
            CompareStats(
                benchmark=benchmark,
                unit=unit,
                baseline_mean=arithmetic_mean(baseline_runs),
                baseline_geomean=geometric_mean(baseline_runs),
                baseline_median=float(statistics.median(baseline_runs)),
                comparison_mean=arithmetic_mean(comparison_runs),
                comparison_geomean=geometric_mean(comparison_runs),
                comparison_median=float(statistics.median(comparison_runs)),
                mean_delta_pct=delta_pct(arithmetic_mean(baseline_runs), arithmetic_mean(comparison_runs)),
                geomean_delta_pct=delta_pct(geometric_mean(baseline_runs), geometric_mean(comparison_runs)),
                median_delta_pct=delta_pct(float(statistics.median(baseline_runs)),
                                           float(statistics.median(comparison_runs))),
                baseline_runs=len(baseline_runs),
                comparison_runs=len(comparison_runs),
            )
        )

    return sort_rows(rows)


def order_key(benchmark: str) -> tuple[int, str]:
    try:
        return (BENCHMARK_ORDER.index(benchmark), benchmark)
    except ValueError:
        return (len(BENCHMARK_ORDER), benchmark)


def sort_rows(rows: list[BenchStats] | list[CompareStats]) -> list:
    return sorted(rows, key=lambda row: order_key(row.benchmark))


def render_table(headers: list[str], body: list[list[str]], fmt: str) -> None:
    if fmt == "tsv":
        print("\t".join(headers))
        for row in body:
            print("\t".join(row))
        return

    if fmt == "markdown":
        print("| " + " | ".join(headers) + " |")
        print("| " + " | ".join("---" for _ in headers) + " |")
        for row in body:
            print("| " + " | ".join(row) + " |")
        return

    widths = [len(h) for h in headers]
    numeric_cols = set(range(2, len(headers)))

    for row in body:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    def fmt_row(row: list[str]) -> str:
        out: list[str] = []
        for idx, cell in enumerate(row):
            if idx in numeric_cols:
                out.append(cell.rjust(widths[idx]))
            else:
                out.append(cell.ljust(widths[idx]))
        return " | ".join(out)

    print(fmt_row(headers))
    print("-+-".join("-" * w for w in widths))
    for row in body:
        print(fmt_row(row))


def render_single(rows: list[BenchStats], fmt: str) -> None:
    headers = ["Benchmark", "Unit", "Mean", "GeoMean", "Median", "Runs"]
    body = [
        [
            row.benchmark,
            row.unit,
            f"{row.mean:.3f}",
            f"{row.geomean:.3f}",
            f"{row.median:.3f}",
            str(row.runs),
        ]
        for row in rows
    ]
    render_table(headers, body, fmt)


def render_compare(rows: list[CompareStats], fmt: str, baseline_label: str, comparison_label: str) -> None:
    headers = [
        "Benchmark",
        "Unit",
        f"{baseline_label} Mean",
        f"{comparison_label} Mean",
        "Mean Δ%",
        f"{baseline_label} GeoMean",
        f"{comparison_label} GeoMean",
        "GeoMean Δ%",
        f"{baseline_label} Median",
        f"{comparison_label} Median",
        "Median Δ%",
        f"{baseline_label} Runs",
        f"{comparison_label} Runs",
    ]
    body = [
        [
            row.benchmark,
            row.unit,
            f"{row.baseline_mean:.3f}",
            f"{row.comparison_mean:.3f}",
            f"{row.mean_delta_pct:+.1f}",
            f"{row.baseline_geomean:.3f}",
            f"{row.comparison_geomean:.3f}",
            f"{row.geomean_delta_pct:+.1f}",
            f"{row.baseline_median:.3f}",
            f"{row.comparison_median:.3f}",
            f"{row.median_delta_pct:+.1f}",
            str(row.baseline_runs),
            str(row.comparison_runs),
        ]
        for row in rows
    ]
    render_table(headers, body, fmt)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Summarize ROGuard lmbench subset logs with mean, geomean, and median"
    )
    parser.add_argument("log_a", help="first log file")
    parser.add_argument("log_b", nargs="?", help="optional second log file for comparison")
    parser.add_argument("--format", choices=("pretty", "markdown", "tsv"), default="pretty")
    parser.add_argument("--label-a", default="A")
    parser.add_argument("--label-b", default="B")
    args = parser.parse_args()

    flat_a = flatten_benchmarks(args.log_a)

    if args.log_b is None:
        render_single(compute_stats(flat_a), args.format)
        return 0

    flat_b = flatten_benchmarks(args.log_b)
    render_compare(compute_compare(flat_a, flat_b), args.format, args.label_a, args.label_b)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

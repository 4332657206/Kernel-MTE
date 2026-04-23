#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import statistics
from dataclasses import dataclass


HEADER_RE = re.compile(r"^=== (.+) \[run (\d+)/(\d+)\] ===$")
FLOAT_RE = re.compile(r"(-?\d+(?:\.\d+)?)")
PAIR_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s*$")


@dataclass
class Section:
    name: str
    body: list[str]


@dataclass
class ScalarRow:
    benchmark: str
    unit: str
    baseline_median: float
    comparison_median: float
    delta_pct: float
    baseline_runs: int
    comparison_runs: int


MAIN_SCALAR_BENCHMARKS = (
    "tlb -M 64M",
    "lat_syscall null",
    "lat_syscall read",
    "lat_syscall write",
    "lat_syscall stat",
    "lat_syscall fstat",
    "lat_syscall open",
    "lat_pipe",
    "lat_mmap 1m",
    "lat_pagefault",
    "lat_proc fork",
    "lat_proc exec",
)

MAIN_CTX_PROCESSES = ("4", "8", "16", "32")
MAIN_MEM_POINTS = (
    ("lat_mem_rd 16 128", "16.00000"),
    ("lat_mem_rd 64 128", "64.00000"),
)
APPENDIX_SCALAR_BENCHMARKS = (
    "mhz",
    "bw_mem 64M rd",
    "bw_mem 64M wr",
    "bw_mem 64M cp",
)


@dataclass
class MainRow:
    benchmark: str
    unit: str
    baseline_median: float
    comparison_median: float
    delta_pct: float


def section_blocks(path: str) -> list[Section]:
    sections: list[Section] = []
    current_name: str | None = None
    current_body: list[str] = []

    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n")
            match = HEADER_RE.match(line)
            if match:
                if current_name is not None:
                    sections.append(Section(name=current_name, body=current_body))
                current_name = match.group(1)
                current_body = []
                continue

            if current_name is not None:
                current_body.append(line)

    if current_name is not None:
        sections.append(Section(name=current_name, body=current_body))

    return sections


def median(values: list[float]) -> float:
    return float(statistics.median(values))


def delta_pct(idle: float, heavy: float) -> float:
    if idle == 0:
        return 0.0
    return ((heavy - idle) / idle) * 100.0


def parse_scalar_value(name: str, body: list[str]) -> tuple[str, float] | None:
    text = "\n".join(body)
    first_data = next((line.strip() for line in body if line.strip()), "")

    scalar_patterns = [
        ("mhz", r"([\d.]+)\s+MHz", "MHz"),
        ("lat_syscall ", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_select ", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_pipe", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_unix", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_fifo", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_tcp", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_udp", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_connect", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_sig ", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_proc ", r":\s*([\d.]+)\s+microseconds", "us"),
        ("lat_pagefault", r":\s*([\d.]+)\s+microseconds", "us"),
        ("tlb ", r"tlb:\s*([\d.]+)\s+pages", "pages"),
    ]

    for prefix, pattern, unit in scalar_patterns:
        if name == prefix or name.startswith(prefix):
            match = re.search(pattern, text)
            if match:
                return unit, float(match.group(1))
            return None

    if name.startswith("lat_mmap "):
        match = PAIR_RE.match(first_data)
        if match:
            return "us", float(match.group(2))
        return None

    if name.startswith("bw_mem "):
        match = PAIR_RE.match(first_data)
        if match:
            return "MB/s", float(match.group(2))
        return None

    return None


def parse_lat_ctx(body: list[str]) -> dict[str, float] | None:
    values: dict[str, float] = {}
    for raw in body:
        line = raw.strip().strip('"')
        if not line or line.startswith("size="):
            continue
        match = PAIR_RE.match(line)
        if not match:
            continue
        procs = match.group(1)
        usec = float(match.group(2))
        values[procs] = usec

    return values or None


def parse_lat_mem_rd(body: list[str]) -> dict[str, float] | None:
    values: dict[str, float] = {}
    for raw in body:
        line = raw.strip().strip('"')
        if not line or line.startswith("stride="):
            continue
        match = PAIR_RE.match(line)
        if not match:
            continue
        size_mb = match.group(1)
        latency = float(match.group(2))
        values[size_mb] = latency

    return values or None


def parse_log(path: str) -> tuple[dict[str, list[float]], dict[str, str], dict[str, list[dict[str, float]]], dict[str, list[dict[str, float]]]]:
    scalar_runs: dict[str, list[float]] = {}
    scalar_units: dict[str, str] = {}
    lat_ctx_runs: dict[str, list[dict[str, float]]] = {}
    lat_mem_rd_runs: dict[str, list[dict[str, float]]] = {}

    for section in section_blocks(path):
        scalar = parse_scalar_value(section.name, section.body)
        if scalar is not None:
            unit, value = scalar
            scalar_runs.setdefault(section.name, []).append(value)
            scalar_units[section.name] = unit
            continue

        if section.name.startswith("lat_ctx "):
            parsed = parse_lat_ctx(section.body)
            if parsed is not None:
                lat_ctx_runs.setdefault(section.name, []).append(parsed)
            continue

        if section.name.startswith("lat_mem_rd "):
            parsed = parse_lat_mem_rd(section.body)
            if parsed is not None:
                lat_mem_rd_runs.setdefault(section.name, []).append(parsed)
            continue

    return scalar_runs, scalar_units, lat_ctx_runs, lat_mem_rd_runs


def build_scalar_rows(baseline_runs: dict[str, list[float]], baseline_units: dict[str, str],
                      comparison_runs: dict[str, list[float]], comparison_units: dict[str, str]) -> list[ScalarRow]:
    rows: list[ScalarRow] = []
    keys = sorted(set(baseline_runs) & set(comparison_runs))

    for key in keys:
        if key == "lat_proc shell":
            continue
        unit = baseline_units.get(key) or comparison_units.get(key) or "value"
        baseline_med = median(baseline_runs[key])
        comparison_med = median(comparison_runs[key])
        rows.append(
            ScalarRow(
                benchmark=key,
                unit=unit,
                baseline_median=baseline_med,
                comparison_median=comparison_med,
                delta_pct=delta_pct(baseline_med, comparison_med),
                baseline_runs=len(baseline_runs[key]),
                comparison_runs=len(comparison_runs[key]),
            )
        )

    return rows


def average_delta(values: list[float]) -> float:
    if not values:
        return 0.0
    return sum(values) / len(values)


def aggregate_structured(runs: list[dict[str, float]]) -> dict[str, float]:
    keys = sorted({k for run in runs for k in run})
    out: dict[str, float] = {}
    for key in keys:
        vals = [run[key] for run in runs if key in run]
        if vals:
            out[key] = median(vals)
    return out


def build_main_rows(
    scalar_rows: list[ScalarRow],
    baseline_ctx: dict[str, list[dict[str, float]]],
    comparison_ctx: dict[str, list[dict[str, float]]],
    baseline_mem: dict[str, list[dict[str, float]]],
    comparison_mem: dict[str, list[dict[str, float]]],
) -> list[MainRow]:
    rows: list[MainRow] = []

    scalar_map = {row.benchmark: row for row in scalar_rows}
    for bench in MAIN_SCALAR_BENCHMARKS:
        row = scalar_map.get(bench)
        if row is None:
            continue
        rows.append(
            MainRow(
                benchmark=bench,
                unit=row.unit,
                baseline_median=row.baseline_median,
                comparison_median=row.comparison_median,
                delta_pct=row.delta_pct,
            )
        )

    ctx_key = "lat_ctx -s 0 2 4 8 16 32"
    if ctx_key in baseline_ctx and ctx_key in comparison_ctx:
        baseline_ctx_med = aggregate_structured(baseline_ctx[ctx_key])
        comparison_ctx_med = aggregate_structured(comparison_ctx[ctx_key])
        for proc_count in MAIN_CTX_PROCESSES:
            if proc_count not in baseline_ctx_med or proc_count not in comparison_ctx_med:
                continue
            base = baseline_ctx_med[proc_count]
            comp = comparison_ctx_med[proc_count]
            rows.append(
                MainRow(
                    benchmark=f"lat_ctx ({proc_count} procs)",
                    unit="us",
                    baseline_median=base,
                    comparison_median=comp,
                    delta_pct=delta_pct(base, comp),
                )
            )

    for bench_key, size_point in MAIN_MEM_POINTS:
        if bench_key not in baseline_mem or bench_key not in comparison_mem:
            continue
        baseline_mem_med = aggregate_structured(baseline_mem[bench_key])
        comparison_mem_med = aggregate_structured(comparison_mem[bench_key])
        if size_point not in baseline_mem_med or size_point not in comparison_mem_med:
            continue
        base = baseline_mem_med[size_point]
        comp = comparison_mem_med[size_point]
        rows.append(
            MainRow(
                benchmark=f"{bench_key} @ {size_point} MiB",
                unit="ns/load",
                baseline_median=base,
                comparison_median=comp,
                delta_pct=delta_pct(base, comp),
            )
        )

    return rows


def build_appendix_rows(scalar_rows: list[ScalarRow]) -> list[MainRow]:
    rows: list[MainRow] = []
    scalar_map = {row.benchmark: row for row in scalar_rows}

    for bench in APPENDIX_SCALAR_BENCHMARKS:
        row = scalar_map.get(bench)
        if row is None:
            continue
        rows.append(
            MainRow(
                benchmark=bench,
                unit=row.unit,
                baseline_median=row.baseline_median,
                comparison_median=row.comparison_median,
                delta_pct=row.delta_pct,
            )
        )

    return rows


def render_table(headers: list[str], rows: list[list[str]], fmt: str) -> None:
    if fmt == "tsv":
        print("\t".join(headers))
        for row in rows:
            print("\t".join(row))
        return

    if fmt == "markdown":
        print("| " + " | ".join(headers) + " |")
        print("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            print("| " + " | ".join(row) + " |")
        return

    widths = [len(h) for h in headers]
    numeric_cols = set(range(2, len(headers)))

    for row in rows:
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
    for row in rows:
        print(fmt_row(row))


def render_scalar(rows: list[ScalarRow], fmt: str,
                  baseline_label: str, comparison_label: str) -> None:
    headers = [
        "Benchmark",
        "Unit",
        f"{baseline_label} Median",
        f"{comparison_label} Median",
        "Delta %",
        f"{baseline_label} Runs",
        f"{comparison_label} Runs",
    ]
    body = [
        [
            row.benchmark,
            row.unit,
            f"{row.baseline_median:.3f}",
            f"{row.comparison_median:.3f}",
            f"{row.delta_pct:+.1f}",
            str(row.baseline_runs),
            str(row.comparison_runs),
        ]
        for row in rows
    ]
    latency_deltas = [row.delta_pct for row in rows if row.unit == "us"]
    body.append([
        "TOTAL",
        "latency-only",
        "",
        "",
        f"{average_delta(latency_deltas):+.1f}",
        "",
        "",
    ])
    render_table(headers, body, fmt)


def render_structured(title: str, unit: str,
                      baseline_runs: dict[str, list[dict[str, float]]],
                      comparison_runs: dict[str, list[dict[str, float]]],
                      fmt: str,
                      baseline_label: str,
                      comparison_label: str) -> None:
    keys = sorted(set(baseline_runs) & set(comparison_runs))
    for key in keys:
        baseline_med = aggregate_structured(baseline_runs[key])
        comparison_med = aggregate_structured(comparison_runs[key])
        common_points = sorted(set(baseline_med) & set(comparison_med), key=lambda x: float(x))
        headers = [title, unit, f"{baseline_label} Median", f"{comparison_label} Median", "Delta %"]
        body: list[list[str]] = []
        deltas: list[float] = []
        for point in common_points:
            baseline_value = baseline_med[point]
            comparison_value = comparison_med[point]
            d = delta_pct(baseline_value, comparison_value)
            deltas.append(d)
            body.append([
                key,
                point,
                f"{baseline_value:.3f}",
                f"{comparison_value:.3f}",
                f"{d:+.1f}",
            ])
        if body:
            body.append([key, "TOTAL", "", "", f"{average_delta(deltas):+.1f}"])
            print()
            render_table(headers, body, fmt)


def render_main(rows: list[MainRow], fmt: str,
                baseline_label: str, comparison_label: str) -> None:
    headers = [
        "Benchmark",
        "Unit",
        f"{baseline_label} Median",
        f"{comparison_label} Median",
        "Delta %",
    ]
    body = [
        [
            row.benchmark,
            row.unit,
            f"{row.baseline_median:.3f}",
            f"{row.comparison_median:.3f}",
            f"{row.delta_pct:+.1f}",
        ]
        for row in rows
    ]
    body.append([
        "TOTAL",
        "latency-only",
        "",
        "",
        f"{average_delta([row.delta_pct for row in rows if row.unit != 'pages']):+.1f}",
    ])
    render_table(headers, body, fmt)


def render_appendix(rows: list[MainRow], fmt: str,
                    baseline_label: str, comparison_label: str) -> None:
    headers = [
        "Benchmark",
        "Unit",
        f"{baseline_label} Median",
        f"{comparison_label} Median",
        "Delta %",
    ]
    body = [
        [
            row.benchmark,
            row.unit,
            f"{row.baseline_median:.3f}",
            f"{row.comparison_median:.3f}",
            f"{row.delta_pct:+.1f}",
        ]
        for row in rows
    ]
    body.append([
        "TOTAL",
        "mixed",
        "",
        "",
        f"{average_delta([row.delta_pct for row in rows if row.unit != 'MHz']):+.1f}",
    ])
    render_table(headers, body, fmt)


def latex_escape(text: str) -> str:
    return (
        text.replace("\\", "\\textbackslash{}")
            .replace("_", "\\_")
            .replace("%", "\\%")
            .replace("&", "\\&")
    )


def render_main_latex(rows: list[MainRow], baseline_label: str, comparison_label: str,
                      caption: str, label: str) -> None:
    print(r"\begin{table}[t]")
    print(r"\centering")
    print(r"\begin{tabular}{l l r r r}")
    print(r"\toprule")
    print(
        f"Benchmark & Unit & {latex_escape(baseline_label)} Median & {latex_escape(comparison_label)} Median & $\\Delta$ (\\%) \\\\"
    )
    print(r"\midrule")
    for row in rows:
        print(
            f"{latex_escape(row.benchmark)} & {latex_escape(row.unit)} & "
            f"{row.baseline_median:.3f} & {row.comparison_median:.3f} & {row.delta_pct:+.1f} \\\\"
        )
    total = average_delta([row.delta_pct for row in rows if row.unit != "pages"])
    print(r"\midrule")
    print(f"Total & latency-only &  &  & {total:+.1f} \\\\")
    print(r"\bottomrule")
    print(r"\end{tabular}")
    print(f"\\caption{{{latex_escape(caption)}}}")
    print(f"\\label{{{label}}}")
    print(r"\end{table}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare lmbench practical subset logs for paper-ready tables")
    parser.add_argument("baseline_log")
    parser.add_argument("comparison_log")
    parser.add_argument("--format", choices=("pretty", "markdown", "tsv", "latex"), default="pretty")
    parser.add_argument("--baseline-label", default="Baseline")
    parser.add_argument("--comparison-label", default="Comparison")
    parser.add_argument("--main-only", action="store_true",
                        help="render only the paper main-table shortlist")
    parser.add_argument("--appendix-only", action="store_true",
                        help="render only the appendix/control shortlist")
    parser.add_argument(
        "--latex-caption",
        default="Practical microbenchmark comparison between the baseline and ROGuard-enabled configurations on Pixel 8a.",
        help="caption text for --format latex",
    )
    parser.add_argument(
        "--latex-label",
        default="tab:lmbench-practical",
        help="LaTeX label for --format latex",
    )
    args = parser.parse_args()

    baseline_scalar, baseline_units, baseline_ctx, baseline_mem = parse_log(args.baseline_log)
    comparison_scalar, comparison_units, comparison_ctx, comparison_mem = parse_log(args.comparison_log)

    scalar_rows = build_scalar_rows(baseline_scalar, baseline_units, comparison_scalar, comparison_units)
    if args.main_only:
        main_rows = build_main_rows(
            scalar_rows,
            baseline_ctx,
            comparison_ctx,
            baseline_mem,
            comparison_mem,
        )
        if args.format == "latex":
            render_main_latex(
                main_rows,
                args.baseline_label,
                args.comparison_label,
                args.latex_caption,
                args.latex_label,
            )
        else:
            print("## Main Table")
            render_main(main_rows, args.format, args.baseline_label, args.comparison_label)
        return 0

    if args.appendix_only:
        appendix_rows = build_appendix_rows(scalar_rows)
        print("## Appendix Table")
        render_appendix(appendix_rows, args.format, args.baseline_label, args.comparison_label)
        return 0

    print("## Scalar Summary")
    render_scalar(scalar_rows, args.format, args.baseline_label, args.comparison_label)
    print()
    print("## lat_ctx Detail")
    render_structured("Benchmark", "Processes", baseline_ctx, comparison_ctx,
                      args.format, args.baseline_label, args.comparison_label)
    print()
    print("## lat_mem_rd Detail")
    render_structured("Benchmark", "Size MiB", baseline_mem, comparison_mem,
                      args.format, args.baseline_label, args.comparison_label)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

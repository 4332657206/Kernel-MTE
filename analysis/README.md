# Analysis Guide

This directory contains the minimal analysis scripts needed to turn the raw
logs in `../evidence/` into the text summaries used by the paper.

## Attack Success Analysis

Example:

```bash
python3 classify_replay_trials.py --table-format pretty --table-a \
  ../evidence/attacks/idle_cpu4_4000.log \
  ../evidence/attacks/idle_cpu8_4000.log \
  ../evidence/attacks/heavy-global_cpu8_4000.log
```

Use this script on the raw logs under `../evidence/attacks/`.

## TLB / Trace Analysis

Examples:

```bash
python3 summarize_trace_by_cpu.py \
  ../evidence/tracing/local_all_idle.log

python3 summarize_trace_by_cpu.py \
  ../evidence/tracing/local_all_heavy-global.log

python3 summarize_trace_by_cpu.py \
  ../evidence/tracing/local_all_heavy-prime.log
```

Interpretation:

- `local_all_idle.log` corresponds to Idle
- `local_all_heavy-global.log` corresponds to Heavy-global
- `local_all_heavy-prime.log` corresponds to Heavy-prime

## Performance Analysis

Example:

```bash
python3 analyze_roguard_subset_stats.py \
  ../evidence/performance/260422_lmbench_roguard_off.log \
  ../evidence/performance/260422_lmbench_roguard_on.log \
  --label-a off --label-b on
```

This compares the finalized off/on lmbench logs included in the artifact.

# Claims Map

## Performance

Claim:
- ROGuard introduces low runtime overhead on the lmbench subset.

Evidence:
- `evidence/performance/260422_lmbench_roguard_off.log`
- `evidence/performance/260422_lmbench_roguard_on.log`

Analysis:
- `analysis/analyze_roguard_subset_stats.py`

## Attack Success Behavior

Claim:
- Replay outcomes vary by workload, CPU placement, and flush-wait timing.

Evidence:
- `evidence/attacks/idle_cpu*.log`
- `evidence/attacks/heavy-prime_cpu4_*.log`
- `evidence/attacks/heavy-global_cpu8_*.log`

Analysis:
- `analysis/classify_replay_trials.py`

Interpretation note:
- `idle_*` logs correspond to idle workload trials.
- `heavy-prime_*` logs correspond to heavy-prime workload trials.
- `heavy-global_*` logs correspond to heavy-global workload trials.

## TLB / Flush Tracing

Claim:
- TLB-related behavior differs across idle, heavy-global, and heavy-prime settings.

Evidence:
- `evidence/tracing/local_all_idle.log`
- `evidence/tracing/local_all_heavy-global.log`
- `evidence/tracing/local_all_heavy-prime.log`

Analysis:
- `analysis/summarize_trace_by_cpu.py`

Interpretation note:
- `local_all_idle.log` is treated as the idle trace.
- `local_all_heavy-global.log` is treated as the heavy-global trace.
- `local_all_heavy-prime.log` is treated as the heavy-prime trace.

# Artifact Scope

This draft artifact currently contains:

- user-space exploit/PoC source files under `src/user/`
- kernel patch bundles under `src/kernel/`
- kernel module source files under `src/kernel_module/`
- raw attack logs under `evidence/attacks/`
- raw trace logs under `evidence/tracing/`
- finalized lmbench comparison logs under `evidence/performance/`
- minimal analysis scripts under `analysis/`

This draft artifact currently does not contain:

- plotting code
- measurement harness/orchestration scripts
- adb/QEMU automation scripts

Current source coverage note:

- `ex_aarw.c`, `ex_attack.c`, `ex_aaw.c`, and `ex_type_confusion.c` are included.
- `module_ex.c`, `module_stack_bof.c`, and `module_type_confusion.c` are included under `src/kernel_module/`.
- `ex_cve.c` is not present in the current workspace snapshot and is therefore not included in this draft.

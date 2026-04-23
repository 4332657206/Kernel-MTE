# Exploiting Android Kernel under MTE protection

This repository contains the artifact for *Exploiting Android Kernel under MTE protection*. It includes the user-space exploit code, kernel patch bundles, vulnerable kernel modules, raw evaluation logs, and minimal analysis scripts used to reproduce the attack, tracing, and performance results discussed in the paper.

## Demo

A demonstration video of the stack-based overflow exploit is available here:

https://github.com/user-attachments/assets/6893428c-6645-47f5-a45b-e1c2996ee385

## Overview

This artifact contains three main components:

- user-space exploit and proof-of-concept code used in our evaluation
- kernel patches and vulnerable kernel modules used to build the research environment
- raw logs and minimal analysis scripts used to summarize attack, tracing, and performance results

## Attack Overview

The paper studies how an attacker can still turn kernel memory corruption into privilege escalation even when Arm MTE is enabled in synchronous mode on a Pixel device.

Our attack model assumes:

- an Android device with kernel MTE enabled in Sync mode
- an unprivileged attacker-controlled application
- a kernel bug class that MTE does not reliably stop, such as type confusion, stack corruption, or other logic/state errors that do not immediately create a tag mismatch

The attack starts from an initial AAR/AAW primitive, rewrites the page-table permissions protecting the static helper-path page, and then revives usermode-helper execution to gain root privileges.

- **1. Kernel Base and PGD Discovery.** The exploit identifies the kernel image base and locates `swapper_pg_dir` as the starting point for the page-table walk.
- **2. Software-Based Page Table Walk.** It resolves the virtual address of `CONFIG_STATIC_USERMODEHELPER_PATH` to the leaf translation entry that protects the target read-only page.
- **3. Permission Modification.** It clears the relevant permission bits so the helper-path page becomes writable at EL1.
- **4. Helper-Path Overwrite and Root Execution.** It overwrites the static helper path with an attacker-controlled script path and triggers usermode-helper execution to run that script as root.

On Pixel devices, this baseline chain can be further simplified. Because the linear mapping and early page-table placement are sufficiently deterministic in practice, the exploit can be reduced to an AAW-only variant that starts from pre-computed target addresses instead of discovering them dynamically with AAR.

## Defense Overview

The artifact also includes `ROGuard`, a lightweight runtime mitigation that detects unauthorized permission changes on critical read-only kernel pages.

- **1. Target PTE Caching.** At boot time, `ROGuard` walks the kernel page table once and caches the leaf translation entry for the monitored target page.
- **2. TLB-Flush Triggering.** It hooks arm64 TLB-flush paths and uses them to schedule deferred verification work instead of scanning in the hot path.
- **3. Deferred Verification and Policy Action.** In worker context, it checks whether the monitored page has become writable and then logs or panics depending on policy.

## Repository Structure

```text
.
├── src/
│   ├── user/                  # User-space exploit / PoC code
│   ├── kernel/                # Kernel patch bundles
│   └── kernel_module/         # Vulnerable kernel module source
├── analysis/                  # Minimal analysis scripts used for the paper
├── evidence/
│   ├── attacks/               # Raw attack logs
│   ├── tracing/               # Raw TLB / locality tracing logs
│   └── performance/           # Raw lmbench-based performance logs
├── docs/                      # Scope notes and claim mapping
└── README.md                  # This file
```

## Artifact Components

- **User-Space Exploits.** `src/user/` contains the user-space exploit programs and shared headers used in the evaluation. These files cover the page-table manipulation chain itself as well as the synthesized vulnerability paths used to obtain the initial primitive in the controlled research setup.
- **Vulnerable Kernel Modules.** `src/kernel_module/` contains the vulnerable research modules used to expose the stack-based overflow, type-confusion, and carrier-module behaviors discussed in the implementation section of the paper.
- **Kernel Patch Bundles.** The kernel-related artifact is organized as three patch bundles:
  - `src/kernel/0001-roguard-config-and-repro.patch`
    Configuration and environment changes required for the research setup.
  - `src/kernel/0002-roguard-runtime.patch`
    Core ROGuard runtime integration, including page-table and TLB-related changes.
  - `src/kernel/0003-exploit-lab-helpers.patch`
    Helper changes used for exploit evaluation in a research environment, including the other lab-specific modifications.

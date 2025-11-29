# Confidential Security Prototype Lab (confsec-lab)

## 1. Purpose

`confsec-lab` is a prototype stack for **confidential VM security experiments**. It is designed to look and feel like something that could be wired into a modern confidential computing platform (e.g., SEV-style TEEs), while remaining small and easy to reason about.

The core goals are:

- **Runtime policy evaluation for confidential VMs**
- **Fast prototyping of policy changes via patches**
- **End-to-end forensic logging with a hash-chain root**
- **A clear path to integration with hardware TEEs and attestation flows**

All logic is explicit, deterministic, and built from standard systems components (Rust and a small C kernel stub).

---

## 2. High-level architecture

At a high level, the system has three major roles:

- **Host / hypervisor side**
  - Launches a “secure session” (real VM or simulated).
  - Sends initial configuration / parameters.
  - Retrieves a final **forensic root** that summarizes all security-relevant actions inside the guest.

- **Guest / confidential VM side**
  - Runs a **security transition engine** (`conf_core`).
  - Collects VM state features (mocked at first, later from a kernel stub).
  - Evaluates a **reference policy** and a **variant policy** per step.
  - Logs all events to `conf_forensic` and computes a reward signal.
  - Optionally applies patches and tunes parameters via `conf_arena`.

- **Kernel / OS side**
  - A small kernel module (`conf_kmod_stub`) exposes compact, security-relevant state (e.g., counters, basic telemetry) to the guest runtime.

### Crate layout

```text
confsec-lab/
├── Cargo.toml
├── docs/
│   ├── 00_overview.md
│   ├── 01_mapping_to_amd_role.md
│   ├── 02_sev_integration_plan.md
│   └── 03_sdl_and_threats.md
└── crates/
    ├── conf_core
    ├── conf_patch
    ├── conf_forensic
    ├── conf_arena
    ├── conf_guest_runtime
    ├── conf_host_controller
    └── conf_kmod_stub
```

---

## 3. Core engine (conf_core)

`conf_core` hosts the **security transition engine**. Conceptually it is a small, configurable function that maps **VM state features** to **policy decisions**, with explicit intermediate regions that can be inspected and patched.

Key concepts:

- **`MapId(u32)`**
  - Identifies a particular map implementation.
  - Example: `0 = VmStateMap`.

- **`RegionId(u32)`**
  - Identifies regions of security relevance within a map.
  - For `VmStateMap`:
    - `0` → pre-policy internal state (pre-activation).
    - `1` → post-policy internal state (post-activation).
    - `2` → output decision vector (e.g., `[allow_score, deny_score]`).

- **`TransitionParams`**
  - `mapping_scale: f32` – interpreted as a **policy strictness** factor.
  - `lambda: f32` – reserved for future “policy blending” behaviour.

- **`TransitionMap` trait**
  - `eval_dense`: reference behaviour (baseline policy).
  - `eval_transitional`: variant behaviour (e.g., stricter or experimental policy).
  - `get_region` / `set_region`: per-run access to internal regions, used for patches and inspection.

Phase 1 provides a single concrete implementation, `VmStateMap`, which internally uses a small 2–2–2 MLP-style computation. This is framed as **policy math over encoded VM state**, not as a generic ML component.

---

## 4. Patching, logging, and tuning

### Patching (conf_patch)

`conf_patch` defines patch specifications and an `apply_patch` helper that operate on any `TransitionMap` implementation.

Patch kinds include:

- Scaling a region (`ScaleRegion { factor }`) to tighten/loosen parts of the internal policy.
- Adding an offset (`AddOffset { delta }`) to adjust baseline scores.
- Clamping (`Clamp { min, max }`) to enforce hard thresholds.

Patches are **per-run**: they modify the internal activations of the current evaluation, not the underlying parameters.

### Forensic logging (conf_forensic)

`conf_forensic` records every important action as a `ForensicEvent` and maintains a **hash-chain root** over the event sequence.

Representative events:

- `RunStart` – evaluation step begins for a given run id and parameters.
- `RunResult` – outputs from reference and variant policies, plus their difference.
- `PatchApplied` – documented changes to internal regions.
- `ArenaUpdate` – parameter updates driven by the reward signal.

Each `append` call updates a 32-byte root using a simple hash chain. The final root serves as a **TEE-friendly attestation value** that summarizes the run.

### Policy tuning (conf_arena)

`conf_arena` provides a small **bandit-style tuner** over `TransitionParams`.

- The reward is defined as `-L2(diff)` between variant and reference decisions.
- A simple epsilon-greedy policy explores or exploits different parameter settings.

This lets the system search for policy variants that satisfy new constraints while staying close to trusted baseline behaviour.

---

## 5. Guest and host roles

### Guest runtime (conf_guest_runtime)

The guest runtime runs **inside** the confidential VM. It:

1. Collects VM state features (mocked at first, then from `conf_kmod_stub`).
2. Evaluates both reference and variant policies via `VmStateMap`.
3. Logs the results to `conf_forensic`.
4. Applies patches when configured to do so.
5. Updates parameters via `conf_arena`.
6. Exposes the final forensic root to the host.

A small binary (e.g., `guest_demo`) exercises this flow.

### Host controller (conf_host_controller)

The host controller plays the role of **hypervisor / launch orchestrator**. It:

- Starts a “trusted session” (in Phase 1: a local process / VM running `guest_demo`).
- Sends initial and updated configuration parameters.
- Fetches the final forensic root from the guest.

It is built around a `TrustedEnvironment` trait so that a later implementation can call into real SEV APIs without changing the rest of the stack.

---

## 6. Kernel stub (conf_kmod_stub)

`conf_kmod_stub` is a minimal Linux kernel module implemented in C.

- Exposes a small amount of state via `/dev/confsec_stats`.
- Provides an example of **kernel-level integration**.
- Is read by the Rust guest runtime, which converts the exported struct into a `Vector` for `VmStateMap`.

This closes the loop from **kernel → guest runtime → security engine → forensic root**.

---

## 7. Phase 1 vs Phase 2

- **Phase 1** (this prototype)
  - Single map (`VmStateMap`) wired through all layers.
  - Mock guest session and local process-based `TrustedEnvironment`.
  - Simple kernel stub or mocked kernel state.

- **Phase 2** (integration-oriented)
  - Replace the mock `TrustedEnvironment` with SEV/PSP bindings.
  - Strengthen state collection, logging, and threat modeling.
  - Consider exporting the forensic root into a real attestation report.

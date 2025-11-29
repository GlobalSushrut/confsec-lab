# Mapping confsec-lab to an AMD PSO / SEV-style Role

This document connects the `confsec-lab` architecture to the kinds of responsibilities typically found in a confidential computing / platform security role, such as AMD PSO working with SEV.

The goal is to show that this repository is not just a math toy: it is a **cross-layer, security-focused prototype** that exercises host, guest, kernel, policy, and attestation-style concerns.

---

## 1. Prototyping confidential computing features

**Job expectation**: Design and prototype new confidential computing features, policies, or flows.

**Repository mapping**:

- `crates/conf_core`
  - Encodes confidential VM state into vectors.
  - Evaluates **reference policies** and **variant policies** over that state.
  - Exposes explicit regions for experimentation and inspection.

- `crates/conf_patch`
  - Provides a way to inject **runtime policy changes** without rebuilding firmware or hypervisors.
  - Patches affect internal state for the current evaluation, enabling safe what-if experiments.

- `crates/conf_arena`
  - Offers a small bandit-style tuner that searches parameter space (e.g., strictness factors) while monitoring behavioural drift from a trusted baseline.

Together, these crates form a **policy experimentation harness** tailored for confidential VMs.

---

## 2. Kernel, OS, and driver experience

**Job expectation**: Be comfortable working across kernel, OS, and user space.

**Repository mapping**:

- `crates/conf_kmod_stub`
  - A small Linux kernel module written in C.
  - Exposes security-relevant counters or telemetry via `/dev/confsec_stats`.
  - Represents a realistic touch point with the operating system kernel.

- Guest-side integration (in `crates/conf_guest_runtime`)
  - Rust code opens `/dev/confsec_stats` and translates the exported struct into a `Vector` for `VmStateMap`.
  - Demonstrates **user–kernel interaction** and the ability to carry kernel data into a higher-level security policy engine.

This combination shows a **full vertical slice**: kernel module → device node → user-space Rust → security evaluation.

---

## 3. Host / hypervisor and TEE orchestration

**Job expectation**: Understand TEE lifecycle (launch, configure, attest) and be able to build tools around it.

**Repository mapping**:

- `crates/conf_host_controller`
  - Defines a `TrustedEnvironment` trait representing TEE-like operations:
    - Start a secure session.
    - Send configuration/parameters.
    - Fetch a final root from the session.
  - Phase 1 implementation uses local processes or VMs.
  - The interface is designed so that later it can be wired to SEV launch and attestation commands.

- `crates/conf_guest_runtime`
  - Represents the **inside-TEE** component.
  - Runs the security engine, applies patches, and maintains the forensic log.

This division mirrors a **host + confidential VM** architecture familiar to SEV.

---

## 4. Security properties, logging, and attestation

**Job expectation**: Quantify and improve security properties, reason about telemetry and attestation.

**Repository mapping**:

- `crates/conf_forensic`
  - Records every important action as a structured event.
  - Maintains a **hash-chain root** over the event sequence.
  - The final root is a compact, attestation-ready summary of the full policy evolution.

- Reward and parity logic in `conf_core` + `conf_arena`
  - Dense path = **trusted baseline**.
  - Transitional path = **experimental policy**.
  - Reward = negative distance between the two decision vectors.
  - This framing supports a systematic way to track **behavioural drift** when changing policies.

- `docs/02_sev_integration_plan.md` and `docs/03_sdl_and_threats.md` (planned)
  - Make the mapping to SEV-style APIs and SDL practices explicit.

This design aligns well with **policy attestation** and **change tracking** in a confidential computing environment.

---

## 5. Rust + C systems programming

**Job expectation**: Work effectively in Rust and C/C++, especially for low-level systems code.

**Repository mapping**:

- Rust
  - All core crates (`conf_core`, `conf_patch`, `conf_forensic`, `conf_arena`, `conf_guest_runtime`, `conf_host_controller`) are written in Rust.
  - Emphasis on clear types, explicit state transitions, and testable components.

- C
  - `conf_kmod_stub` is implemented as a small Linux kernel module in C.
  - Demonstrates ability to:
    - Write and build kernel-side components.
    - Define a stable ABI for user space.

This pairing showcases **safe Rust** for orchestration and policy, and **C** for the kernel boundary where Rust adoption is still partial.

---

## 6. De-risking new security technology via PoCs

**Job expectation**: Build PoCs and experiments that reduce risk for new ideas before they reach production firmware or silicon.

**Repository mapping**:

- **End-to-end experiment flow**
  - Host controller launches a session and provides parameters.
  - Guest runtime collects state, runs policies, tunes parameters, and logs everything.
  - Forensic root is returned to the host as a stable experiment artifact.

- **Rapid iteration**
  - New policies can be encoded as new `TransitionMap` implementations.
  - New patches can be defined without altering the engine structure.
  - Tuning strategies can be swapped out via different `ArenaPolicy` implementations.

This stack makes it easy to **prototype and evaluate** new confidentiality-related mechanisms with realistic boundaries (host/guest/kernel) but low operational cost.

---

## 7. Cross-layer collaboration

**Job expectation**: Collaborate across firmware, OS, and tooling teams.

**Repository mapping**:

- `conf_host_controller` ↔ host / hypervisor teams.
- `conf_guest_runtime` ↔ VM and middleware teams.
- `conf_kmod_stub` ↔ kernel and driver teams.
- `conf_core`, `conf_patch`, `conf_forensic`, `conf_arena` ↔ security architecture and research.

The design intentionally separates concerns so that each layer can be discussed and evolved with the appropriate specialists while maintaining a coherent end-to-end story.

---

## 8. Summary

`confsec-lab` is intended to demonstrate:

- An understanding of **confidential VM lifecycles** and TEE concepts.
- Practical experience with **kernel modules**, **user–kernel interfaces**, and **Rust-based runtimes**.
- A concrete pattern for **runtime policy experimentation** and **forensic attestation**.

It is small enough to understand in a code review, but structured enough to be a realistic starting point for more advanced SEV or TEE integration work.

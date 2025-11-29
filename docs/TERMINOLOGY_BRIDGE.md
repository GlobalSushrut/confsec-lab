# Terminology Bridge – confsec-lab

This document maps confsec-lab concepts to generic confidential-computing terminology. It helps readers translate between this prototype and platform-specific language.

## 1. Host / guest / kernel

- **conf_host_controller**
  - Prototype role: host controller / management plane.
  - Generic meaning: component that launches secure sessions, sends configuration, and collects results.

- **conf_guest_runtime**
  - Prototype role: guest-side runtime.
  - Generic meaning: agent running inside a confidential VM that performs policy evaluation and logging.

- **conf_kmod_stub**
  - Prototype role: kernel/OS telemetry provider.
  - Generic meaning: minimal kernel component exporting security-relevant statistics to user-space.

## 2. Policy engine and maps

- **conf_core::TransitionMap**
  - Prototype role: interface for security transition maps.
  - Generic meaning: any component that maps encoded system state to a decision vector, with explicit hooks for internal regions.

- **conf_core::VmStateMap**
  - Prototype role: concrete map using a small MLP-style computation.
  - Generic meaning: internal policy engine that:
    - Takes a state vector (e.g., telemetry, counters).
    - Produces a decision vector (e.g., scores, risk levels).

- **RegionId**
  - Prototype role: identifier for internal regions (pre-activation, post-activation, output).
  - Generic meaning: handle for parts of the internal state space that can be inspected or patched.

## 3. Parameters and tuning

- **TransitionParams { mapping_scale, lambda }**
  - Prototype role: tunable parameters that affect policy behaviour.
  - Generic meaning: small set of scalar knobs that control policy strictness or blending.

- **conf_arena::ArenaPolicy**
  - Prototype role: interface for parameter selection logic.
  - Generic meaning: strategy for exploring and refining parameter settings based on feedback.

- **SimpleBanditPolicy**
  - Prototype role: epsilon-greedy tuner over `TransitionParams`.
  - Generic meaning: simple bandit-like search algorithm for balancing exploration and exploitation.

## 4. Patching and runtime changes

- **conf_patch::PatchKind**
  - Prototype role: describes how to modify a region (scale, offset, clamp).
  - Generic meaning: specification of controlled runtime changes to internal policy state.

- **conf_patch::PatchSpec**
  - Prototype role: identifies which map and region to patch and how.
  - Generic meaning: a unit of policy change that can be logged, reasoned about, and potentially rolled back.

## 5. Forensics and attestation

- **conf_forensic::ForensicEvent**
  - Prototype events: `SessionStart`, `RunStart`, `RunResult`, `PatchApplied`, `ArenaUpdate`.
  - Generic meaning: structured record of policy-related actions and outcomes.

- **conf_forensic::ForensicLog**
  - Prototype role: maintains an ordered list of events and a hash-chain root.
  - Generic meaning: minimal append-only log with a cryptographic commitment to its contents.

- **Forensic root (root_hex)**
  - Prototype role: hex string representing the final hash-chain state.
  - Generic meaning: attestation-friendly summary of the entire policy evolution in a session.

## 6. Attestation client

- **conf_sev_stub::SevAttestationClient**
  - Prototype role: stub for a SEV/SNP-style attestation client.
  - Generic meaning: abstraction for talking to a platform’s attestation service.

- **conf_sev_stub::SevReport**
  - Prototype role: simplified structure representing an attestation report.
  - Generic meaning: container for report bytes, platform info, measurement status, and an embedded forensic root.

## 7. Sessions and challenges

- **session_id**
  - Prototype role: host-chosen identifier for an experiment run.
  - Generic meaning: label for associating host-side context with guest-side logs and attestations.

- **challenge ([u8; 32])**
  - Prototype role: random nonce supplied by the host to bind logs to a particular run.
  - Generic meaning: value that prevents replay and ties attestation evidence to a specific interaction.

## 8. Putting it together

In confsec-lab, these components form a bridge between:

- A concrete, inspectable Rust implementation (maps, patches, logs, tuners), and
- A generic confidential-computing mental model (host/guest/kernel, attestation, policy evolution).

This terminology mapping is designed so that platform experts can immediately see how to:

- Swap in real telemetry sources (e.g., richer kernel statistics).
- Replace `conf_sev_stub` internals with real attestation code.
- Extend `VmStateMap` with more advanced policy or state-encoding logic.

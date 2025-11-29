# Threat Model – confsec-lab

This document describes the threat model for the confsec-lab prototype. It focuses on how the host controller, guest runtime, kernel stub, and forensic engine behave in the presence of different adversaries.

## 1. Assets

- **A1 – Guest state features**
  - Telemetry exported via `ConfSecStats` (or future kernel hooks).
  - Encoded into `Vector` and fed to `VmStateMap`.

- **A2 – Policy configuration**
  - `TransitionParams { mapping_scale, lambda }`.
  - Choice of `ArenaPolicy` implementation.

- **A3 – Forensic log and root**
  - Sequence of `ForensicEvent`s:
    - `SessionStart`, `RunStart`, `RunResult`, `PatchApplied`, `ArenaUpdate`.
  - Hash-chain root `ForensicLog::root` and its hex representation.

- **A4 – Session binding**
  - `session_id` chosen by the host.
  - Random `challenge` used to seed the log via `SessionStart`.

## 2. Actors

- **Host controller**
  - Runs `host_demo` and, in the future, would drive real confidential VMs.
  - Trusted to:
    - Generate nonces/challenges.
    - Interpret forensic roots.

- **Guest runtime**
  - Runs inside a confidential VM (or process) and executes `GuestRuntime` logic.
  - Trusted to:
    - Implement `VmStateMap` correctly.
    - Apply patches as specified.
    - Append all relevant events to `ForensicLog`.

- **Kernel / OS**
  - Provides telemetry (`ConfSecStats` or equivalent) to guest user-space.
  - May be partially trusted or untrusted depending on deployment.

- **External adversary**
  - Network-level attacker with no direct access to host or guest memory.

- **Malicious host or hypervisor** (future SEV/SNP scenario)
  - Can schedule and introspect VMs, but should not be able to:
    - Forge valid attestation reports.
    - Tamper with guest memory without detection.

## 3. Threats in scope

- **T1 – Policy drift and regressions**
  - Changing `TransitionParams` or patches may cause subtle behavioural changes.
  - Confsec-lab tracks this by:
    - Comparing dense vs transitional outputs.
    - Using reward = `-L2(diff)`.
    - Recording `ArenaUpdate` events for each change.

- **T2 – Unlogged policy changes**
  - A change to policy that is not captured in logs undermines forensic value.
  - Mitigation:
    - All patches go through `apply_patch` and produce `PatchApplied` events.
    - Parameter updates go through `ArenaPolicy::next_params` and are logged as `ArenaUpdate`.

- **T3 – Replay or confusion between sessions**
  - Replaying forensic logs from one session as if they belonged to another.
  - Mitigation:
    - Each log starts with `SessionStart { session_id, challenge }`.
    - The hash-chain root commits to `SessionStart` and all subsequent events.

- **T4 – Tampering with the forensic log**
  - Removing, reordering, or modifying events.
  - Mitigation:
    - Hash-chain construction: `new_root = H(old_root || serialized_event)`.
    - Any modification changes the final root.

## 4. Threats partially in scope

- **T5 – Compromised guest runtime**
  - If the guest runtime is fully compromised, it can fabricate events or skip logging.
  - Current prototype assumes the guest runtime binary is measured/attested by the underlying platform.
  - Future work:
    - Bind binary identity and configuration into attestation reports.

- **T6 – Malicious or buggy kernel telemetry**
  - Kernel stats might be biased or forged.
  - Confsec-lab treats kernel telemetry as input; it does not attempt to detect all possible kernel compromise.
  - Future work:
    - Cross-check kernel telemetry with independent signals (e.g., hardware performance counters).

## 5. Threats out of scope (prototype level)

- **T7 – Side-channel attacks**
  - Cache timing, power analysis, and speculative-execution side channels are out of scope.

- **T8 – Physical access attacks**
  - Direct physical tampering with hardware and buses is out of scope.

- **T9 – Full SEV/SNP hardware verification**
  - Confsec-lab currently stubs SEV/SNP interactions via `conf_sev_stub`.
  - It does not perform full, real hardware attestation on a developer laptop.

## 6. Security goals

- **G1 – Traceability of policy evolution**
  - Every change in policy parameters and patches during a session is recorded and contributes to the final root.

- **G2 – Session binding**
  - Forensic roots are bound to a host-chosen `session_id` and `challenge`.

- **G3 – Composability with hardware attestation**
  - Forensic roots are designed to be carried in a hardware attestation report.
  - Verifiers can jointly reason about:
    - Platform/VM measurement.
    - Internal policy evolution as captured by confsec-lab.

- **G4 – Minimal, inspectable design**
  - The codebase is small, with explicit data types and logging points.
  - This makes it easier to review and reason about than a monolithic, opaque system.

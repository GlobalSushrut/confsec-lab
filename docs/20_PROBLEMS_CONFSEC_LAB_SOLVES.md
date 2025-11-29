# Twenty Hard Problems confsec-lab Tackles

This document lists twenty concrete problems that show up in confidential computing / TEE / SEV-SNP style systems, and explains how **confsec-lab** addresses each one with real, inspectable engineering.

The aim is to make the prototype look like something you could *buy* or build on, not just a toy experiment.

---

## 1. Binding an experiment run to a single verifiable root

**Problem.** In many systems you can re-run a workload, but you cannot get a single cryptographic value that commits to *everything that happened* in that run.

**How confsec-lab solves it.**
- `conf_forensic::ForensicLog` maintains a hash chain over all `ForensicEvent`s.
- `append` computes `new_root = H(old_root || serialized_event)`.
- `root_hex()` yields a stable hex commitment to the entire session history.

**Where it lives.** `crates/conf_forensic/src/lib.rs` and all crates using `ForensicLog` (`conf_guest_runtime`, `conf_host_controller`).

---

## 2. Session binding and replay resistance

**Problem.** Logs and roots can be replayed across different sessions if they are not bound to a session identifier and challenge.

**How confsec-lab solves it.**
- First event in every log is `ForensicEvent::SessionStart { session_id, smid, challenge, guest_os_hash }`.
- The hash chain commits to this event, so the final root is unique to `(session_id, challenge, smid, guest_os_hash)`.
- `host_demo` always prints `session_id` and `challenge_hex` alongside the root.

**Where it lives.**
- Forensic events: `crates/conf_forensic/src/lib.rs`.
- Session wiring: `GuestRuntime::with_session` in `crates/conf_guest_runtime/src/lib.rs`.
- Host CLI: `crates/conf_host_controller/src/bin/host_demo.rs`.

---

## 3. Tracking policy drift under small parameter changes

**Problem.** Small changes to policy parameters can cause subtle behavioural drift that is hard to see and reason about.

**How confsec-lab solves it.**
- `VmStateMap` exposes both `eval_dense` and `eval_transitional` paths.
- `GuestRuntime::run_step` computes both, then logs:
  - `RunResult { dense_output, transitional_output, diff }`.
- The reward is `-L2(diff)`, so every step records how far the transitional behaviour drifts from the reference.

**Where it lives.**
- `conf_core::VmStateMap` and `run_with_parity`.
- `conf_guest_runtime::GuestRuntime::run_step`.
- Forensic log entries in `session_*.json`.

---

## 4. Auditable runtime patching of internal policy state

**Problem.** Many systems mutate internal state or apply hotfixes without any durable, structured record of what changed.

**How confsec-lab solves it.**
- Patches are explicit `PatchSpec { id, target_map, target_region, kind }` in `conf_patch`.
- All modifications go through `apply_patch`.
- Successful patches log a `PatchApplied` event with map, region, and `PatchKind`.

**Where it lives.**
- Patch mechanics: `crates/conf_patch/src/lib.rs`.
- Integration: `GuestRuntime::run_step` (patch at `run_id == 10`).
- Evidence: `PatchApplied` entries in forensic JSON.

---

## 5. Internal region visibility for post-mortem analysis

**Problem.** Inference engines and policy systems often hide their internal state, making it impossible to reason about why outputs changed.

**How confsec-lab solves it.**
- `VmStateMap` exposes internal regions via `RegionId(0/1/2)` and `get_region` / `set_region`.
- Patches operate directly on these regions, not just on outer outputs.
- Tests and logs can inspect those regions to confirm patch effects.

**Where it lives.**
- Region mapping and caching: `conf_core/src/lib.rs`.
- Patch usage: `conf_patch` and tests in `conf_core/tests/core_props.rs`.

---

## 6. Reproducible experiments via a simple CLI

**Problem.** Many research prototypes are hard to reproduce; parameters are hidden in code or config fragments.

**How confsec-lab solves it.**
- `host_demo` exposes all important knobs as CLI flags:
  - `--session-id`, `--steps`, `--mapping-scale`, `--lambda`, `--epsilon`, `--log-dir`, `--input0`, `--input1`.
- Each run prints the exact parameters and leaves behind deterministic JSON logs.

**Where it lives.**
- CLI: `crates/conf_host_controller/src/bin/host_demo.rs`.
- Logs: `target/confsec_logs/session_<id>.json` and `.log`.

---

## 7. Guest OS hashing bound into logs and attestation

**Problem.** It is hard to know *which* guest OS image produced a given attestation or log.

**How confsec-lab solves it.**
- `GuestRuntime::with_session` computes a deterministic guest OS hash stub via `compute_guest_os_hash`.
- `guest_os_hash` is recorded in `SessionStart` and committed into the root.
- `verifier_demo` and `host_demo` both surface this value (in logs and TEE report).

**Where it lives.**
- Hashing helper: `compute_guest_os_hash` in `conf_guest_runtime/src/lib.rs`.
- Forensic wiring: `ForensicEvent::SessionStart` in `conf_forensic`.
- Attestation: `embed_guest_os_hash` in `conf_sev_stub` and use in `host_demo` / `verifier_demo`.

---

## 8. SMID (secure-module id) binding per session

**Problem.** Platform or module identity is often hand-waved; architects want to see a concrete place where an SMID could live.

**How confsec-lab solves it.**
- `compute_smid(session_id)` derives a stub SMID from the session.
- `SessionStart { smid, ... }` records it and commits it into the root.
- `verifier_demo` reads `smid` and enforces an optional `--allow-smid` policy.

**Where it lives.**
- SMID helper and wiring: `conf_guest_runtime/src/lib.rs`.
- Forensic record: `conf_forensic::ForensicEvent::SessionStart`.
- Policy check: `crates/conf_host_controller/src/bin/verifier_demo.rs`.

---

## 9. Syscall/exec telemetry captured alongside policy decisions

**Problem.** Runtime security discussions often talk about syscall patterns, but logs rarely bind those patterns to policy decisions.

**How confsec-lab solves it.**
- Each `run_step` creates a `ConfSecStats` with `syscall_counter` and `exec_counter`.
- This is logged as `ForensicEvent::SyscallSample { run_id, syscall_counter, exec_counter }`.
- The hash chain root commits to these per-step samples.

**Where it lives.**
- Telemetry stub: `ConfSecStats` in `conf_kmod_stub`.
- Logging: `GuestRuntime::run_step` in `conf_guest_runtime`.
- JSON output: `SyscallSample` entries in forensic logs.

---

## 10. Policy over syscall footprint and SMID in a verifier

**Problem.** Verifiers often want to enforce simple rules on syscall volume or allowed modules, but lack a structured artifact.

**How confsec-lab solves it.**
- `verifier_demo` reads `session_<id>.json`, deserializes `ForensicEvent`s, and recomputes the root.
- It enforces:
  - `max_syscall_counter` across all `SyscallSample` events.
  - Optional `--allow-smid` equality on the logged SMID.
  - Optional match between `expected_root` and recomputed `root_hex`.

**Where it lives.** `crates/conf_host_controller/src/bin/verifier_demo.rs`.

---

## 11. Attestation client abstraction decoupled from vendor details

**Problem.** Many prototypes bake in a particular SEV/TEE API, making it hard to port or reason about.

**How confsec-lab solves it.**
- Defines a trait `TeeAttestationApi` with methods:
  - `endpoint`, `get_report`, `embed_forensic_root`, `embed_guest_os_hash`, `verify`.
- `SevAttestationClient` implements this trait in a stubbed way.
- `host_demo` and `verifier_demo` target `TeeAttestationApi`, not the concrete type.

**Where it lives.**
- Trait + stub: `crates/conf_sev_stub/src/lib.rs`.
- Usage: `host_demo` and `verifier_demo` in `conf_host_controller`.

---

## 12. Structured forensic data for external tools

**Problem.** Security logs are often ad-hoc text that cannot be consumed easily by analysis pipelines.

**How confsec-lab solves it.**
- `ForensicEvent` derives `Serialize` / `Deserialize` with a stable enum structure.
- `ForensicLog::events_json()` generates pretty JSON arrays.
- JSON logs capture full detail, while `.log` files retain human-readable `Debug` format.

**Where it lives.** `crates/conf_forensic/src/lib.rs` and JSON files under `target/confsec_logs/`.

---

## 13. Testable sensitivity of roots to challenges and patches

**Problem.** It is easy to claim that roots change when challenges or patches change, but hard to prove it.

**How confsec-lab solves it.**
- Unit tests in `conf_core/tests/core_props.rs` include:
  - `different_challenges_produce_different_roots` using `ForensicLog::with_session`.
  - `patch_changes_region_and_output` ensuring patches affect both regions and outputs.
- These tests execute in CI / `cargo test`, not just on paper.

**Where it lives.** `crates/conf_core/tests/core_props.rs`.

---

## 14. Kernel-to-policy telemetry path that is small and inspectable

**Problem.** Real-world telemetry pipelines can be huge; architects want a minimal example that still looks realistic.

**How confsec-lab solves it.**
- `ConfSecStats` is a tiny struct that models kernel counters.
- `as_vector()` converts it to a `Vec<f32>` suitable for `VmStateMap` input.
- `guest_demo` wires `ConfSecStats` into the engine instead of hardcoding vectors.

**Where it lives.**
- Stub ABI: `crates/conf_kmod_stub/src/lib.rs`.
- Guest demo wiring: `crates/conf_guest_runtime/src/bin/guest_demo.rs`.

---

## 15. End-to-end route/graph exploration over policy space

**Problem.** Teams want to explore many parameter branches and compare them, but usually do this ad-hoc.

**How confsec-lab solves it.**
- `conf_route_tree` defines:
  - `RouteNode { id, parent_id, params, forensic_root, reward }`.
  - `RouteDecision` and `RouteTree`.
- `route_explorer` binary performs a BFS over parameter space (`depth`, `branching`) and builds a tree.
- The tree is exported as JSON for external tools.

**Where it lives.**
- Data model: `crates/conf_route_tree/src/lib.rs`.
- CLI: `crates/conf_host_controller/src/bin/route_explorer.rs`.
- Output: `target/confsec_routes/routes.json`.

---

## 16. Correlating route nodes with real forensic runs

**Problem.** Graphs of parameters are helpful only if you can tie them back to concrete evidence.

**How confsec-lab solves it.**
- Each `RouteNode` carries a `forensic_root` from an actual `GuestRuntime` run.
- The same map, policy, and logging pipeline are used as in `host_demo`.
- External tools can join `routes.json` with individual `session_*.json` logs via roots and parameters.

**Where it lives.** `route_explorer`’s `run_node` function in `conf_host_controller`.

---

## 17. Minimal but realistic SEV/SNP integration path

**Problem.** It is unclear how to move from a local prototype to real SEV/SNP or cloud TEE attestation.

**How confsec-lab solves it.**
- `SEV_INTEGRATION_PLAN.md` documents:
  - Phase 1 stub behaviour.
  - Replacement with a real SEV/SNP Rust crate.
  - Cloud integration patterns.
- The `TeeAttestationApi` interface mirrors what those crates need: `get_report`, `verify`, embedding user data.

**Where it lives.** `docs/SEV_INTEGRATION_PLAN.md` and `conf_sev_stub`.

---

## 18. Vendor-neutral terminology and mapping

**Problem.** Different teams use different words for the same ideas (guest/host/kernel, policy, attestation).

**How confsec-lab solves it.**
- `TERMINOLOGY_BRIDGE.md` maps confsec-lab types to generic confidential-computing terms.
- `01_mapping_to_amd_role.md` explains how this lab aligns with AMD PSO/SEV roles without being vendor-locked.

**Where it lives.** `docs/TERMINOLOGY_BRIDGE.md` and `docs/01_mapping_to_amd_role.md`.

---

## 19. Threat model that is actually wired to the implementation

**Problem.** Threat models are often aspirational and not aligned to actual code.

**How confsec-lab solves it.**
- `THREAT_MODEL.md` is written against the existing crates and flows:
  - Assets: telemetry, policy config, forensic roots, session binding.
  - Actors: host controller, guest runtime, kernel, external adversary.
  - Threats in scope: policy drift, unlogged changes, replay, tampering.
- The mitigations directly reference features present in the code.

**Where it lives.** `docs/THREAT_MODEL.md`.

---

## 20. Small, inspectable, end-to-end confidential-computing lab

**Problem.** Many security prototypes are massive and opaque; reviewers cannot realistically understand them.

**How confsec-lab solves it.**
- The entire workspace is a small Rust workspace with clearly separated crates:
  - `conf_core`, `conf_patch`, `conf_forensic`, `conf_arena`, `conf_guest_runtime`, `conf_host_controller`, `conf_kmod_stub`, `conf_sev_stub`, `conf_route_tree`.
- Each layer has:
  - Minimal data types.
  - Explicit, testable behaviour.
  - Structured logs or JSON artifacts.
- Together they form a full host ↔ guest ↔ kernel ↔ TEE pipeline that can be read, reasoned about, and extended by conservative security architects.

**Where it lives.** Workspace layout and design described in `archecture/arch.md` and `docs/00_overview.md`.

# Confidential Security Lab – Architecture

This document describes the architecture of the **confsec-lab** prototype as it is implemented in this workspace. It is written in vendor-neutral language and focuses on the mechanics of the system: host controller, guest runtime, kernel stub, security engine, patching, tuning, and forensic sealing.

## Workspace layout

```text
/home/umesh/Documents/Transitional Mechanics Engine
├── Cargo.toml              # workspace
└── crates/
    ├── conf_core           # core security transition engine
    ├── conf_patch          # patch definitions and application
    ├── conf_forensic       # forensic event log and hash-chain root
    ├── conf_arena          # parameter tuning (bandit-style)
    ├── conf_guest_runtime  # inside-VM runtime and session driver
    ├── conf_host_controller# host-side controller / launcher
    ├── conf_kmod_stub      # kernel/OS-facing stats struct and ABI
    ├── conf_sev_stub       # TEE/attestation client stub
    └── conf_route_tree     # route/graph exploration over policy space
```

The system is designed so that a single concrete map (`VmStateMap`) is wired through all layers, from kernel-level telemetry up through host-visible forensic roots.

## Core data types and engine (conf_core)

- `MapId(u32)`
  - Identifies a map implementation. Phase 1 uses `0 = VmStateMap`.
- `RegionId(u32)`
  - Identifies regions within a map. For `VmStateMap`:
    - `0` → hidden pre-activation.
    - `1` → hidden post-activation.
    - `2` → final output decision vector.
- `PatchId(u32)`
  - Identifies a patch specification.
- `TransitionParams`
  - `mapping_scale: f32` – policy strictness / scaling factor.
  - `lambda: f32` – reserved for future blending behaviour.
- `Vector(Vec<f32>)`, `Matrix(Vec<Vec<f32>>)`
  - Minimal containers for state encodings and weight matrices.

### TransitionMap trait (conf_core)

```rust
pub trait TransitionMap {
    fn id(&self) -> MapId;

    fn eval_dense(&self, input: &Vector) -> Vector;

    fn eval_transitional(&self, input: &Vector, params: &TransitionParams) -> Vector;

    fn get_region(&self, region: RegionId) -> Option<Vector>;

    fn set_region(&mut self, region: RegionId, value: &Vector);
}
```

Each concrete map implements both a dense reference path and a transitional path. Phase 1 sets the transitional path equal to the dense path, optionally scaled by `mapping_scale`. Regions expose per-run internal activations for inspection and patching.

### VmStateMap (conf_core)

- Structure:
  - Dimensions: `input_dim`, `hidden_dim`, `output_dim`.
  - Weights:
    - `w1: Matrix` (hidden × input).
    - `b1: Vector` (hidden).
    - `w2: Matrix` (output × hidden).
    - `b2: Vector` (output).
  - Cached regions (last run), stored via interior mutability:
    - `last_hidden_pre: Option<Vector>`.
    - `last_hidden_post: Option<Vector>`.
    - `last_output: Option<Vector>`.

- Dense evaluation:
  - `hidden_pre = W1 * x + b1` (stored as Region 0).
  - `hidden_post = ReLU(hidden_pre)` (stored as Region 1).
  - `output_dense = W2 * hidden_post + b2` (stored as Region 2).

- Transitional evaluation (Phase 1):
  - Uses the same dense pipeline but scales the final output by `mapping_scale`.
  - If `mapping_scale == 1.0`, dense and transitional outputs are identical.

- Region mapping for patches:
  - `RegionId(0)` ↔ `last_hidden_pre`.
  - `RegionId(1)` ↔ `last_hidden_post`.
  - `RegionId(2)` ↔ `last_output`.

`conf_core` also exposes `run_with_parity<M: TransitionMap>`, which runs dense and transitional paths and returns both outputs plus their difference vector.

## Patching layer (conf_patch)

- `PatchKind`:
  - `ScaleRegion { factor: f32 }` – scales a region, tightening or loosening behaviour.
  - `AddOffset { delta: f32 }` – shifts baseline scores or internal activations.
  - `Clamp { min: f32, max: f32 }` – enforces hard bounds.
- `PatchSpec`:
  - `id: PatchId`.
  - `target_map: MapId`.
  - `target_region: RegionId`.
  - `kind: PatchKind`.
- `apply_patch<M: TransitionMap>`:
  - Confirms `map.id()` matches `target_map`.
  - Reads the target region via `get_region`.
  - Applies the requested transformation to the vector.
  - Writes back via `set_region`.

For `VmStateMap`, a canonical example is scaling `RegionId(1)` (hidden post-activation) by a factor such as `10.0` during a specific run.

## Forensic layer (conf_forensic)

- `ForensicEvent`:
  - `SessionStart { session_id, challenge }` – binds a run to a host-supplied identifier and random challenge.
  - `RunStart { run_id, map_id, params }`.
  - `RunResult { run_id, dense_output, transitional_output, diff }`.
  - `PatchApplied { run_id, patch_id, map_id, region_id, kind }`.
  - `ArenaUpdate { step, reward, param_snapshot }`.
- `ForensicLog`:
  - Maintains an ordered list of events.
  - Maintains a 32-byte root.
  - `new()` constructs an empty log.
  - `with_session(session_id, challenge)` constructs a log that immediately records `SessionStart`.
  - `append(event)`:
    - Serializes event with `format!("{:?}", event)`.
    - Updates the root using a hash chain: `new_root = H(old_root || serialized_event)`.
  - `root_hex()` outputs the root as a hex string.

This provides a compact, attestation-friendly seal over the full session history.

## Arena layer (conf_arena)

- `ArenaPolicy` trait:
  - `init_params() -> TransitionParams`.
  - `next_params(current: &TransitionParams, reward: f32) -> TransitionParams`.
- `SimpleBanditPolicy`:
  - Field: `epsilon: f32`.
  - `init_params` returns a starting point (e.g., `mapping_scale = 0.25`, `lambda = 1.0`).
  - `next_params` uses an epsilon-greedy strategy to either explore (perturb parameters) or exploit (keep current).

The reward used in this prototype is `-L2(diff)` between transitional and dense outputs, so higher reward means behaviour stays close to the reference.

## Guest runtime layer (conf_guest_runtime)

- `GuestRuntime<M: TransitionMap, P: ArenaPolicy>`:
  - Fields: `map`, `policy`, `log: ForensicLog`, `params: TransitionParams`.
  - `new(map, policy, initial_params)` – basic constructor.
  - `with_session(map, policy, initial_params, session_id, challenge)` – creates a runtime whose log is seeded with `SessionStart`.
  - `run_step(input, run_id)`:
    - Appends `RunStart`.
    - Runs dense evaluation.
    - Optionally applies a patch (Phase 1: scale Region 1 at a specific step).
    - Runs transitional evaluation.
    - Computes `diff` and reward.
    - Appends `RunResult` and `ArenaUpdate`.
    - Updates `params` via `policy.next_params`.
  - `root_hex()` – exposes the current forensic root.

- `run_session(...)` helper:
  - Constructs a `GuestRuntime` with `with_session`.
  - Runs a fixed number of steps over a given input.
  - Returns the final `root_hex`.

## Host controller layer (conf_host_controller)

- Library:
  - `SessionHandle` and `TrustedEnvironment` trait define a generic interface for starting sessions, sending configuration, and fetching roots.
  - `LocalMockEnvironment` is a stub implementation.

- Binary `host_demo`:
  - Generates a `session_id` and random 32-byte `challenge`.
  - Builds a `VmStateMap` and `SimpleBanditPolicy`.
  - Calls `run_session` in-process with the chosen `input`, `steps`, `session_id`, and `challenge`.
  - Prints:
    - `session_id`.
    - `challenge_hex`.
    - `forensic_root`.

This demonstrates how a host-like component can bind a challenge to a guest-side experiment and obtain a single hex commitment to all internal decisions.

## Kernel stub layer (conf_kmod_stub)

- `ConfSecStats` struct:
  - Example fields: `syscall_counter`, `exec_counter`.
  - `as_vector()` converts counters into a `Vec<f32>` for use as engine input.

In a more complete build, this crate would correspond to a small kernel module and its user-space bindings, providing real telemetry for the guest runtime to consume.

## Attestation layer (conf_sev_stub)

- `SevReport` struct:
  - `raw_report: Vec<u8>` – opaque attestation payload.
  - `forensic_root: Option<[u8; 32]>` – bound to the confsec-lab session.
  - `measurement_ok: bool` – stubbed measurement status for now.
  - `platform_info: String` – textual description of the platform.
- `SevAttestationClient`:
  - `new(endpoint: String)` – constructs a client pointing at a management or attestation endpoint.
  - `get_attestation_report(challenge: &[u8])` – returns a stub report derived from the challenge.
  - `verify_measurement(report: &SevReport)` – verifies measurement status (stubbed in Phase 1).
  - `embed_forensic_root(report: &mut SevReport, forensic_root: &[u8; 32])` – binds the confsec-lab root into the report.

This crate defines the interface for wiring confsec-lab into real TEE attestation flows while remaining usable in a non-TEE developer environment.

## Route tree layer (conf_route_tree)

The `conf_route_tree` crate (planned) will represent a tree or graph of policy experiments:

- `RouteNode`:
  - `id: u64`.
  - `parent_id: Option<u64>`.
  - `params: TransitionParams`.
  - `forensic_root: [u8; 32]`.
  - `reward: f32`.
- `RouteDecision`:
  - Encodes how a child node differs from its parent (e.g., patch applied, parameter change).
- `RouteTree`:
  - Holds nodes and edges, representing explored branches of policy space.

This enables symbolic-style exploration of different security routes, each branch backed by a forensic root and parameter history.

## End-to-end experiment flow

1. Host chooses `session_id`, random `challenge`, input vector, and number of steps.
2. Host triggers a run (Phase 1: via `host_demo` calling `run_session` in-process).
3. Guest runtime:
   - Seeds its log with `SessionStart`.
   - Repeats `run_step` for the requested number of steps, applying patches and tuning parameters.
4. After the last step, the final forensic root summarizes the entire session.

This flow turns each experiment into a deterministic, fully recorded confidential-computing session, represented by a single hex root that can be treated as an attestation-friendly commitment.

## Capability map – problems addressed

The current stack is designed to address several recurring problems in confidential-computing and runtime security prototypes:

- **Policy drift tracking**
  - Dense vs transitional outputs and reward `-L2(diff)` make behavioural drift visible for every run.

- **Runtime policy patching with evidence**
  - `PatchSpec` and `PatchApplied` events capture exactly when and how internal state was modified.

- **Session binding and replay resistance**
  - `SessionStart { session_id, challenge }` and the hash chain ensure roots are tied to a specific interaction.

- **Attestation-ready experiment summaries**
  - `ForensicLog::root` and `SevAttestationClient::embed_forensic_root` provide a compact value suitable for TEE attestation reports.

- **Reproducible experiments via CLI**
  - `host_demo` exposes session id, steps, parameters, input vector, and log directory as CLI flags.
  - Each run leaves behind structured JSON suitable for offline analysis.

- **Kernel-to-policy telemetry pipeline**
  - `ConfSecStats` and its `as_vector()` method define a concrete path from kernel counters to policy input.

- **Structured forensic data for tools**
  - JSON logs from `ForensicLog::events_json()` can be consumed by external analysis tools and dashboards.

- **Attestation client abstraction**
  - `conf_sev_stub` shows how to integrate with a platform attestation API without hard-coding vendor details.

-- **Guest OS hash and SMID binding**
  - `SessionStart` carries both a guest OS hash and a stubbed SMID, and the hash-chain root commits to them for each session.

- **Syscall and exec telemetry per step**
  - `SyscallSample` events record syscall and exec counters on each step, giving a realistic internal OS view alongside policy outputs.

- **Route/graph exploration of policy space**
  - `conf_route_tree` allows multiple policy branches to be compared side-by-side, each with its own forensic root, reward profile, and implicit syscall footprint.

Together, these capabilities make confsec-lab closer to a reusable component or product than a one-off prototype, while keeping the implementation small and understandable.

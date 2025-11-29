# Transitional Mechanics Engine – Preplanning

## Goals (Phase 1)
- Define a minimal, clean core for the Transitional Mechanics Engine (TME).
- Implement one concrete map: a 2-2-2 MLP (`MlpMap`).
- Wire `MlpMap` through the full pipeline:
  - `tme_core` (types, `TransitionMap`, `MlpMap` dense + transitional)
  - `tme_patch` (region-based patches)
  - `tme_forensic` (event log + hash chain root)
  - `tme_arena` (simple epsilon-greedy policy over `TransitionParams`)
  - `run_experiment` harness (end-to-end run with logging and reward).

No probabilistic models, no opaque heuristics: just deterministic maps, explicit parameters, and a forensic trail.

## Phase 1 Scope (locked)
- **Maps**
  - Implement `MlpMap` only (2-2-2 MLP) with:
    - `eval_dense`: reference dense computation.
    - `eval_transitional`: initially equal to `eval_dense`, with optional `mapping_scale` applied to the output.
- **Parameters**
  - `TransitionParams { mapping_scale: f32, lambda: f32 }`.
  - For now, `lambda` is reserved for later transitional math; `mapping_scale` may scale the MLP output.
- **Regions (for MlpMap)**
  - `RegionId(0)`: hidden pre-activation `h_pre = W1 * x + b1`.
  - `RegionId(1)`: hidden post-activation `h_post = ReLU(h_pre)`.
  - `RegionId(2)`: final output `y = W2 * h_post + b2`.
- **Patch semantics**
  - `get_region` / `set_region` operate on last-run activations (not weights).
  - Patches affect the current evaluation only, not future runs.
- **Reward**
  - `reward = -||transitional_output - dense_output||_2`.

## Crate plan
- `tme_core`
  - Core types: `MapId`, `RegionId`, `PatchId`, `TransitionParams`, `Vector`, `Matrix`.
  - Trait: `TransitionMap`.
  - Struct: `MlpMap` (weights, biases, cached regions).
  - Function: `run_with_parity`.
- `tme_patch`
  - `PatchKind`, `PatchSpec`.
  - `apply_patch` over a generic `TransitionMap`.
- `tme_forensic`
  - `ForensicEvent` enum.
  - `ForensicLog` with append + hash-chain root.
- `tme_arena`
  - Trait: `ArenaPolicy`.
  - Struct: `SimpleBanditPolicy` (epsilon-greedy over `TransitionParams`).

## Implementation order
1. Set up Rust workspace and crate skeletons.
2. Implement `tme_core` shared types and `TransitionMap`.
3. Implement `MlpMap` (dense + transitional = dense * optional `mapping_scale`).
4. Add `run_with_parity` and a basic parity test for the 2-2-2 MLP.
5. Implement minimal `tme_patch`, `tme_forensic`, and `tme_arena` as specified.
6. Implement `run_experiment` harness (will live in tests or an example for now).

## Ground rules
- No "AI" terminology in code or documentation.
- Maps are deterministic functions with explicit parameters.
- All important actions (runs, patches, arena updates) produce forensic events.
- The hash-chain root is the primary seal for an experiment run.

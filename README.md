# confsec-lab – Confidential Computing Prototype & SIMB Lab

`confsec-lab` is a small, self-contained Rust workspace that explores **confidential computing**, **attestation**, and **forensic logging** in a way that is understandable to firmware / OS / security engineers.

It models a host–guest–kernel stack with:

- A **forensic hash chain** over all guest runtime events.
- A **TEE-style attestation stub** that binds roots into a report.
- **Syscall / execution telemetry** and patch events.
- A **route/graph explorer** over policy parameters.
- A hardware-ready architecture concept called **SIMB** (Secure Internal Mesh Backbone).

The goal is to provide an executable lab that feels like a miniature, inspectable version of SEV-SNP/TEE-style systems, with clear extension points for real hardware integration.

---

## 1. High-Level Overview

At a high level, `confsec-lab` simulates:

- A **guest runtime** that runs a small transition map, applies patches, and logs detailed events.
- A **forensic layer** that maintains a hash chain over those events and produces a `forensic_root`.
- A **host controller** that drives sessions, collects logs, and mimics a TEE attestation client.
- A **verifier** that replays hash chains from JSON logs and enforces simple security policies.
- A **route tree explorer** that treats policy choices as nodes in a graph and records their forensic roots.

On top of this, the SIMB architecture documents how the same ideas could be integrated into a real AMD-style PSP/SMU/SEV-SNP stack.

---

## 2. Crate Layout

The workspace is organized into small, focused crates:

- **`conf_core`** – Core math and transition map types (vectors, regions, `TransitionMap`, `VmStateMap`).
- **`conf_patch`** – Patch specifications and application logic for mutating internal regions.
- **`conf_forensic`** – Forensic log and `ForensicEvent` enum with a hash-chain `ForensicLog`.
- **`conf_arena`** – Simple parameter / arena management across steps.
- **`conf_guest_runtime`** – Guest runtime that runs the map, logs events, applies patches, and computes a guest OS hash + SMID stub.
- **`conf_kmod_stub`** – Kernel-style telemetry stub (`ConfSecStats` for syscall / exec counters).
- **`conf_sev_stub`** – TEE attestation abstraction (`TeeAttestationApi`) and a stub `SevAttestationClient`.
- **`conf_route_tree`** – Route / graph structures for exploring parameter space and associated forensic roots.
- **`conf_host_controller`** – Host-side binaries for running sessions, exploring routes, and verifying logs.

Documentation lives under `docs/` and `archecture/` (architecture notes, SIMB documents, threat model, etc.).

---

## 3. Key Concepts

### Forensic Hash Chain

`conf_forensic::ForensicLog` maintains a hash chain over `ForensicEvent`s:

- First event: `SessionStart { session_id, smid, challenge, guest_os_hash }`.
- Each `append` updates the root as `H(prev_root || event)`.
- `root_hex()` exposes a hex commitment to the entire history of that session.

This gives you a compact, verifiable summary of:

- Session identity and pseudo-SMID.
- Guest OS hash.
- Per-step results and patch applications.
- Syscall / execution telemetry samples.

### SMID, Guest Hash, and Telemetry

`conf_guest_runtime` computes and records:

- A stub **SMID** from the session id.
- A **guest OS hash** (stub) representing the guest image.
- Per-step **telemetry** via `ConfSecStats` from `conf_kmod_stub` (syscall / exec counters).

These values are embedded into the forensic log and into attestation stubs.

### TEE Attestation Stub

`conf_sev_stub` defines:

- `TeeAttestationApi` – a small trait mirroring a SEV-SNP-like attestation client.
- `SevAttestationClient` – a stub implementation that can embed `forensic_root` and `guest_os_hash` into a `SevReport`.

Host-side binaries use this interface so the lab can later be wired to a real SEV-SNP / TEE library.

### SIMB (Secure Internal Mesh Backbone)

SIMB is an architecture concept layered on top of this lab:

- Treats CPU internals (PSP, SMU, microcode, SNP metadata, guest) as a graph of microstates.
- Proposes a **SIMB Root** that commits to:
  - Boot / firmware measurements.
  - SMID arena.
  - Microstate transitions (graph edges).
  - Telemetry summaries.
  - Guest forensic root (from this lab).
- Designed as a small, incremental extension to existing SEV-SNP attestation flows.

The lab implements the guest/host side today; the SIMB docs show how a PSP/SMU team could do the hardware side.

---

## 4. Binaries and How to Run Them

All commands assume you are in the workspace root:

```bash
cd "Transitional Mechanics Engine"
```

### 4.1 Run a ConfSec Session (host_demo)

Runs a guest session, logs events, and prints the forensic root and attestation stub details.

```bash
cargo run -p conf_host_controller --bin host_demo -- \
  --session-id 7 \
  --steps 16 \
  --mapping-scale 0.25 \
  --lambda 1.0 \
  --epsilon 0.1 \
  --log-dir target/confsec_logs
```

Outputs include:

- `session_id`, `challenge_hex`.
- `forensic_root` (hex) and guest OS hash.
- JSON forensic log: `target/confsec_logs/session_7.json`.
- Text log: `target/confsec_logs/session_7.log`.

### 4.2 Explore Policy Routes (route_explorer)

Builds a small route tree over parameter space and records forensic roots at each node.

```bash
cargo run -p conf_host_controller --bin route_explorer -- \
  --depth 3 \
  --branching 3 \
  --steps 16
```

This generates:

- `target/confsec_routes/routes.json` – route tree with nodes, params, forensic roots, and rewards.

### 4.3 Verify a Session (verifier_demo)

Reads a forensic JSON log, recomputes the root, and enforces SMID / syscall policies.

```bash
cargo run -p conf_host_controller --bin verifier_demo -- \
  --session-id 7 \
  --log-dir target/confsec_logs \
  --max-syscall-counter 200
```

Key checks:

- Recomputes `forensic_root` from events and prints it.
- Ensures the maximum `syscall_counter` stays below the threshold.
- Optionally enforces an SMID allowlist (`--allow-smid`) and expected root (`--expected-root`).
- Uses the TEE stub to simulate attestation verification.

---

## 5. Documentation for Reviewers

Engineers and reviewers who want more context can start here:

- **SIMB AMD Hiring Brief** – `docs/SIMB_AMD_HIRING_BRIEF.md`
  - Short, engineering-focused summary of SIMB and how this repo demonstrates it.
- **SIMB Architecture** – `docs/SIMB_ARCHITECTURE.md`
  - Full architecture write-up mapping SIMB into PSP/SMU/microcode and SEV-SNP.
- **20 Problems This Lab Tackles** – `docs/20_PROBLEMS_CONFSEC_LAB_SOLVES.md`
  - Concrete list of hard problems in confidential computing and how this lab addresses them.
- **Architecture Notes** – `archecture/arch.md`
  - Workspace layout, data flow, and design rationale across crates.

---

## 6. Repo Status

This repository is intended as a **lab**, not a product:

- Code is written for clarity and inspectability over maximum performance.
- Many components (TEE client, SMID, guest OS hash, hardware SIMB graph) are deliberately stubbed, with clear upgrade paths.
- The focus is to give firmware / OS / security engineers a concrete, end-to-end example of:
  - Forensic hash chains.
  - Attestation binding of runtime behaviour.
  - Policy exploration over parameter space.
  - How a SIMB-style concept could be integrated into a real PSP / SEV-SNP stack.

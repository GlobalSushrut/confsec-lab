# SIMB Architecture – Secure Internal Mesh Backbone

This document captures the **SIMB (Secure Internal Mesh Backbone)** architecture in a form suitable for hardware / firmware security engineers (e.g., AMD PSP / SEV / SMU teams) and shows how it maps onto the existing **confsec-lab** code.

The goal is to make this both:

- **Conceptually hardware-ready** – PSP/SMU/microcode integration and boot-level flow.
- **Immediately runnable in software** – via the existing Rust crates and CLIs in this repo.

---

## 0. Purpose

Modern CPU security stacks (SEV-SNP, attestation APIs, etc.) do an excellent job protecting *memory contents* and *guest/host isolation*, but they do **not** explicitly model or seal the *transition graph* between internal components:

- Boot ROM → PSP firmware
- PSP → SMU
- SMU → core clusters and microcode regions
- Microcode → telemetry and counters
- Telemetry → attestation roots and cloud verifiers

**SIMB** introduces a **virtual internal graph** inside the CPU and binds every security-relevant transition to a single **SIMB Root Commitment**. That root merges:

- Boot and PSP measurements
- SMID (secure module identifier) assignment
- Microcode and firmware segment hashes
- Virtual edges in the SIMB graph
- Telemetry counters (syscalls, execs, etc.)
- The confsec-lab **forensic hash chain root**

In this repository, confsec-lab implements the **software half** of SIMB: guest/host runtime, forensic hash chain, SMID stubs, telemetry, and verifiers. The **hardware half** (PSP/SMU/microcode plumbing) is described as a concrete, implementable path for a CPU team.

---

## 1. High-Level Architecture

Textual diagram:

```text
┌───────────────────────────────────────────────┐
│              Physical CPU / SoC              │
└───────────────────────────────────────────────┘
                 │
       (1) Boot Vector → PSP
                 │
       (2) PSP loads SMID Arena / SIMB kernel
                 │
       (3) SIMB Virtual Graph Root (hardware)
                 │
┌───────────────────────────────────────────────┐
│           SIMB Virtual Mesh Layer            │
│  - Nodes: PSP, SMU, microcode, SNP, VMM     │
│  - Edges: signed transitions (tunnels)      │
└───────────────────────────────────────────────┘
                 │
      (4) Guest Runtime (confsec-lab VM)
                 │
       (5) Forensic Hash Chain → TEE report
                 │
                Verifier
```

Key idea: **SIMB does not replace SEV/SNP**. It **augments** it with a first-class *graph of internal transitions* and a root that spans boot, firmware, microcode, telemetry, and guest-level behaviour.

---

## 2. SIMB Core Concepts

### 2.1 SIMB Root

A **SIMB Root** is a single 256-bit value that conceptually binds:

- Boot measurements (ROM, PSP, firmware vectors)
- PSP / SMU firmware measurements
- SMID assignment (per CPU or per session)
- Microcode and SNP metadata hashes
- SIMB virtual graph edges (PSP↔SMU↔cores↔SNP↔VMM↔guest)
- Telemetry counters (syscalls, exec counts, etc.)
- The confsec-lab **forensic_root** (hash chain over all guest events)

In software today, confsec-lab already produces a strong **forensic_root** and binds it to:

- `session_id`
- `smid` (stub)
- `challenge`
- `guest_os_hash`

These are carried in `SessionStart` and attestation stubs.

A hardware implementation would extend this by:

- Including **PSP / SMU / microcode / SNP** measurements into the same root.
- Exposing `SIMB_Root` as an attested value alongside or inside SEV-SNP attestation reports.

### 2.2 SMID Arena

**SMID (Secure Module Identifier)** represents a fingerprint for a module or CPU instance.

**Conceptual hardware design:**

At boot, PSP computes:

```text
SMID = H(PSP_fuse_key || time_nonce || CPU_serial)
```

It then populates an **SMID Arena** – a small table of measurement slots:

| Slot | Purpose                         |
|------|---------------------------------|
| A0   | Microcode segment Merkle root   |
| A1   | Firmware vector hash            |
| A2   | SIMB edge registry hash         |
| A3   | Boot telemetry counters         |
| A4   | Confsec-lab integration hash    |
| A5   | Runtime vCPU enclave hash       |

These values feed into the SIMB Root and are exposed through attestation.

**confsec-lab implementation today:**

- `compute_smid(session_id)` in `conf_guest_runtime` derives a stub SMID from the session.
- `ForensicEvent::SessionStart { session_id, smid, challenge, guest_os_hash }` logs SMID.
- `verifier_demo` can enforce a simple `--allow-smid` policy.

This is a **software surrogate** for the hardware SMID Arena, keeping the wiring and policy path realistic.

### 2.3 SIMB Virtual Graph

Instead of modeling security as a simple chain (boot → OS → app), SIMB treats the platform as a **graph of microstates** and **edges**:

- **Nodes (examples):**
  - PSP microcode block
  - SMU firmware block
  - APIC / interrupt controller region
  - SEV-SNP RMP metadata
  - VMCB region
  - Guest kernel region
  - Guest user process region

- **Edges (examples):**
  - PSP → SMU firmware handoff
  - SMU → core0 microcode init
  - Core0 microcode → SNP RMP update
  - SNP RMP → guest entry

Each edge is signed with a **SIMB tunneling commitment**:

```text
edge_sig = H(SMID || NodeA || NodeB || transition_counter)
```

All such `edge_sig` values form a graph commitment (e.g., Merkle root) – the **SIMB_graph_root**.

**confsec-lab implementation today:**

- At the **guest+policy** level:
  - `RouteTree` and `RouteNode` in `conf_route_tree` represent a graph over `TransitionParams`.
  - Each node carries a `forensic_root` and `reward`.
- At the **per-step** level:
  - `ForensicEvent::RunStart`, `RunResult`, `PatchApplied`, `ArenaUpdate`, and `SyscallSample` represent a sequence of transitions inside the guest.

These form an **executable virtual graph** whose edges are already sealed by the forensic hash chain.

### 2.4 Virtual Tunneling

A **virtual tunnel** in SIMB is a sealed path between two nodes with strong binding to:

- Source node hash
- Destination node hash
- SMID
- Time/cycle window
- Forensic root (guest behaviour summary)

Conceptual equation:

```text
TunnelSeal = H(
    SMID ||
    SourceNodeHash ||
    DestNodeHash ||
    CycleStart ||
    CycleEnd ||
    ForensicRoot
)
```

Hardware PSP/SMU/microcode would compute and cache these seals for critical transitions and inject them into attestation outputs.

**confsec-lab implementation today:**

- We do not yet compute `TunnelSeal` explicitly, but we approximate the ingredients:
  - SMID and `guest_os_hash` are included in `SessionStart`.
  - `ForensicRoot` is the log’s hash chain result.
  - `TeeAttestationApi` embeds `forensic_root` and `guest_os_hash` in a `SevReport` stub.
- `verifier_demo` recomputes the root from JSON and validates simple policies.

A next step would be to introduce a `TunnelSeal` struct in `conf_sev_stub` and include it in `SevReport` or a new `SimdReport` type.

---

## 3. Mapping SIMB to confsec-lab Crates

### 3.1 Forensic Backbone

- **SIMB concept:** Forensic Hash Chain / Internal Mesh Backbone.
- **confsec-lab implementation:**
  - `conf_forensic::ForensicLog` and `ForensicEvent`.
  - Hash chain over events, `root_hex()` as commitment.

### 3.2 SMID and Guest OS Binding

- **SIMB concept:** SMID Arena + image fingerprint.
- **confsec-lab implementation:**
  - `compute_smid` and `compute_guest_os_hash` in `conf_guest_runtime`.
  - `SessionStart { session_id, smid, challenge, guest_os_hash }`.
  - Helper methods `session_smid()` and `session_guest_os_hash()` in `ForensicLog`.

### 3.3 Telemetry and Micro-Transitions

- **SIMB concept:** Microstate and telemetry nodes within the CPU.
- **confsec-lab implementation:**
  - `ConfSecStats` in `conf_kmod_stub` as a kernel-like stats struct.
  - `SyscallSample` events per step in `conf_guest_runtime`.
  - `RunStart`, `RunResult`, `PatchApplied`, `ArenaUpdate` encode transitions.

### 3.4 Graph / Route Layer

- **SIMB concept:** Virtual SIMB mesh.
- **confsec-lab implementation:**
  - `conf_route_tree::{RouteNode, RouteTree, RouteDecision}`.
  - `route_explorer` binary explores branches over `TransitionParams` and logs `routes.json`.

### 3.5 Attestation and Verifier

- **SIMB concept:** SIMB_Root delivered to verifiers, checking:
  - SMID, boot state, microcode, SNP, telemetry, guest behaviour.
- **confsec-lab implementation:**
  - `TeeAttestationApi` + `SevAttestationClient` stub in `conf_sev_stub`.
  - `host_demo` embeds `forensic_root` and `guest_os_hash` into a `SevReport`.
  - `verifier_demo`:
    - Deserializes forensic JSON.
    - Recomputes `root_hex` from events.
    - Enforces syscall and SMID policies.
    - Uses the TEE stub to simulate attestation.

---

## 4. Towards a Hardware Implementation

This section sketches how an AMD CPU/firmware team could turn the confsec-lab prototype into a real SIMB implementation.

### 4.1 PSP / Boot Integration

1. **Boot ROM** loads PSP.
2. **PSP firmware**:
   - Measures ROM and its own image.
   - Initializes **SMID** from fuse keys and CPU serial.
   - Populates the **SMID Arena** (A0–A5 slots) with early measurements.
   - Initializes a **SIMB context** in secure memory.

3. Exposes a PSP API for:
   - Reading `SIMB_Root` or its components.
   - Seeding guest attestation flows (e.g., via SEV-SNP guest report data fields).

### 4.2 SMU and Microcode

- **SMU** records transitions such as:
  - Voltage/frequency changes.
  - Microcode patch loads.
  - RMP updates and other SEV-SNP interactions.

- Each of these becomes an edge in the SIMB graph with an `edge_sig`.

- **Microcode** cooperates by:
  - Emitting small measurement records for key execution phases.
  - Providing hooks that feed into the SIMB context (PSP or SMU-owned buffer).

### 4.3 SNP / VMM / Guest Integration

- **SEV-SNP firmware**:
  - Includes a field for `SIMB_Root` (or a reference) in its attestation.
  - Optionally exposes guest hooks to bind guest-level `forensic_root` into the same report.

- **VMM** and guest OS:
  - Use a lightweight ABI to pass the confsec-lab `forensic_root` and guest hash to the PSP / SEV stack.
  - Could map directly to the existing `TeeAttestationApi` abstraction.

### 4.4 Verifier Side

- Cloud or on-prem verifiers:
  - Validate SEV-SNP reports as usual.
  - Additionally parse SIMB metadata: `SIMB_Root`, SMID, SMID Arena slots.
  - Compare them against policy:
    - Allowed microcode/MIB roots.
    - Allowed SMID ranges.
    - Required SIMB graph versions.
  - Join with confsec-lab forensic JSON / route trees for behavioural checks.

---

## 5. Why This Belongs in a CPU/Firmware Team

- **Unique idea:** models CPU as a **virtual confidential graph tunnel**, not a flat memory protection scheme.
- **Real engineering path:**
  - Clear PSP/SMU/microcode split of responsibilities.
  - Concrete data structures (SMID Arena, SIMB graph edges, SIMB_Root).
  - A working software lab (`confsec-lab`) that exercises the end-to-end story today.
- **Understandable to AMD engineers:**
  - Reuses their mental models (PSP, SMU, SEV-SNP attestation, SNP metadata).
  - Stays orthogonal to SEV-SNP (does not break or replace it).
  - Adds a feature AMD can ship incrementally: SIMB_Root as an extended attestation field.
- **Creates a new category:**
  - **SIMB: Secure Internal Mesh Backbone** – a committed graph of internal transitions, not just pages and registers.

---

## 6. How This Repo Demonstrates SIMB Today

When an engineer clones this repository and runs:

```bash
# Run a session and emit forensic logs + attestation stub
cargo run -p conf_host_controller --bin host_demo -- --session-id 7 --steps 16

# Explore policy routes as a graph
cargo run -p conf_host_controller --bin route_explorer -- --depth 3 --branching 3 --steps 16

# Verify a session against SMID + syscall policy
cargo run -p conf_host_controller --bin verifier_demo -- \
  --session-id 7 \
  --log-dir target/confsec_logs \
  --max-syscall-counter 200
```

they see a **software SIMB lab**:

- SMID and guest OS hash bound into `SessionStart` and roots.
- Per-step syscall/exec telemetry.
- Policy routes in `routes.json`.
- Forensic hash chains recomputed and enforced by `verifier_demo`.
- A TEE abstraction that binds roots and guest hashes into an attestation stub.

This is the **buildable part**: a working, inspectable backbone that demonstrates how SIMB would behave, and how it would integrate with real PSP/SEV-SNP flows on AMD hardware.

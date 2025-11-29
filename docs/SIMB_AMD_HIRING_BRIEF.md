# SIMB / confsec-lab – Hiring Brief for AMD SEV / PSP / Firmware Teams

This is a short, engineering-focused summary of **SIMB (Secure Internal Mesh Backbone)** and the existing **confsec-lab** codebase, written for people who work on PSP, SEV-SNP, SMU, and attestation.

The goal is not to re-explain SEV-SNP. The goal is to show a small, concrete extension point plus a working software lab that explores it.

---

## 1. Problem & Threat Model (Why SIMB Exists)

**Today, SEV-SNP gives you:**

- Measurement and attestation of PSP / firmware chain.
- Guest memory integrity and isolation.
- A report the verifier can check (cert chain, SNP measurements, VMSA / RMP state, etc.).

**What is still hard to express today:**

1. **Internal transition history inside the CPU**
   - Microcode patch path over time.
   - SMU-driven changes in operating points or policies.
   - RMP / SNP metadata mutations between boot and attestation.

2. **Binding guest behaviour summary to that internal history**
   - Did the guest run inside a "normal" execution envelope, or did it exhibit anomalous syscall / policy behaviour?
   - Can a verifier check this *together* with the SNP report, not as a separate, ad-hoc log?

3. **Writing policies like:**

> "Only accept this SEV-SNP VM if:
>  (a) its microcode + SMU path stayed within an approved graph of transitions, and
>  (b) its runtime behaviour matched a known-good profile (syscalls, patches, policy drift)."

SIMB is a proposal for a **single additional root and small metadata** that make those policies possible.

---

## 2. Proposed Primitive: SIMB Root & SMID Arena

### 2.1 SIMB Root (concept)

A **SIMB Root** is a 256-bit value that conceptually commits to:

- Boot/PSP/firmware measurements.
- SMID (secure module identifier).
- Microcode + SMU + SNP metadata transitions (as a small graph of edges).
- Telemetry summaries (e.g., syscall/exec counters).
- A guest-level **forensic root** (hash chain over internal events inside the VM).

This is designed as a small extension to existing SEV-SNP behaviour:

- One new root (`SIMB_Root`) maintained by PSP/SMU.
- One additional field in the SEV-SNP attestation report (or companion structure).

### 2.2 SMID Arena (concept)

At boot, PSP would:

```text
SMID = H(PSP_fuse_key || time_nonce || CPU_serial)
```

and populate a small **SMID Arena** with measurements:

| Slot | Purpose                         |
|------|---------------------------------|
| A0   | Microcode segment Merkle root   |
| A1   | Firmware vector hash            |
| A2   | SIMB edge registry hash         |
| A3   | Boot telemetry counters         |
| A4   | Guest runtime / lab integration |
| A5   | vCPU / enclave image hash       |

The SIMB Root is then a function of:

```text
SIMB_Root = H(ArenaSlots || SIMB_graph_root || guest_forensic_root)
```

The proposal is intentionally limited: a small arena + one root; no ABI breakage in guests, and SEV-SNP flows stay the same except for an additional field.

---

## 3. What Already Exists in This Repo (confsec-lab)

This repository implements the **guest/host side** of the above, as a working lab in Rust.

### 3.1 Forensic Backbone

- `conf_forensic::ForensicLog` and `ForensicEvent` implement a **hash chain** over all runtime events.
- First event is always:

  ```rust
  SessionStart { session_id, smid, challenge, guest_os_hash }
  ```

- The log updates its root as:

  ```text
  root_next = H(root_prev || Debug(event))
  ```

- `root_hex()` gives a commitment to the entire session history.

### 3.2 SMID and Guest Hash (software stand-ins)

- `conf_guest_runtime` has:
  - `compute_smid(session_id) -> u64` (stub SMID derived from session).
  - `compute_guest_os_hash() -> [u8; 32]` (stub guest image hash).
- Both are recorded in `ForensicEvent::SessionStart` and therefore committed into the root.
- Helper methods `session_smid()` and `session_guest_os_hash()` expose these back to the host.

### 3.3 Per-step Telemetry and Policy Drift

- `ConfSecStats` in `conf_kmod_stub` stands in for kernel / OS counters (`syscall_counter`, `exec_counter`).
- `GuestRuntime::run_step` logs:
  - `RunStart { run_id, map_id, params }`.
  - `RunResult { run_id, dense_output, transitional_output, diff }`.
  - `PatchApplied { run_id, patch_id, map_id, region_id, kind }` when a patch is used.
  - `ArenaUpdate { step, reward, param_snapshot }`.
  - `SyscallSample { run_id, syscall_counter, exec_counter }`.
- Reward is `-L2(diff)` between dense and transitional outputs, so drift from a reference behaviour is explicit per step.

### 3.4 Graph / Route Exploration

- `conf_route_tree` defines `RouteNode { id, parent_id, params, forensic_root, reward }` and `RouteTree`.
- `route_explorer` binary does a BFS over policy space:

  ```bash
  cargo run -p conf_host_controller --bin route_explorer -- \
    --depth 3 --branching 3 --steps 16
  ```

- Output: `target/confsec_routes/routes.json` containing a graph of parameter choices, each node tied to a `forensic_root` and `reward`.

### 3.5 TEE Stub and Verifier

- `conf_sev_stub` defines `TeeAttestationApi` and a stub `SevAttestationClient`.
- `host_demo` binary:
  - Runs the guest runtime.
  - Prints `session_id`, `challenge_hex`, `forensic_root`, `guest_os_hash_hex`.
  - Embeds `forensic_root` and `guest_os_hash` into a stub `SevReport` via `TeeAttestationApi`.

- `verifier_demo` binary:
  - Reads `session_<id>.json` from `target/confsec_logs/`.
  - Deserializes `ForensicEvent`s and recomputes `root_hex` from scratch.
  - Enforces:
    - `max_syscall_counter` across all `SyscallSample` events.
    - Optional `--allow-smid` equality for the SMID from `SessionStart`.
    - Optional `--expected-root` equality.
  - Uses `TeeAttestationApi` to simulate an attestation client.

Engineers can run this end to end in a few commands and see how SIMB-style information flows from guest to verifier.

---

## 4. What Is Implemented vs What Is Hypothetical

This table is meant to be honest about what exists in code versus what would live in PSP/SMU/microcode.

| Piece                    | Hardware Concept                             | Implemented in confsec-lab?                |
|--------------------------|----------------------------------------------|--------------------------------------------|
| SMID                     | PSP-owned SMID derived from fuses/serial     | Stub `compute_smid(session_id)` in guest   |
| SMID Arena (A0–A5)      | PSP table of microcode/firmware/graph hashes | Represented conceptually; not in code      |
| SIMB_graph_root         | Merkle root of PSP/SMU/microcode edges       | Represented by `RouteTree` + event log     |
| Guest forensic_root     | Hash chain over guest runtime events         | Implemented (`ForensicLog` + events)       |
| SIMB_Root               | H(Arena || SIMB_graph_root || forensic_root) | Conceptual only (could be added as type)   |
| Attested output         | SNP report + extra SIMB field(s)             | Stub `SevReport` via `TeeAttestationApi`   |
| Verifier policies       | Check SNP + SIMB_Root + behaviour summaries  | `verifier_demo` over JSON + stub report    |

The intention is that PSP/SMU/microcode would implement the **left column**; the **right column** shows that the guest/host/verification side is already exercised.

---

## 5. How This Could Be Prototyped on Real AMD Hardware

At a high level, without changing guest ABI semantics:

1. **PSP firmware**
   - Allocate a small SMID Arena in secure memory.
   - Compute SMID at boot and populate initial slots (microcode root, ROM, firmware vector).
   - Expose SIMB-related measurements to SEV-SNP report generation logic.

2. **SMU / microcode**
   - Record a handful of critical transitions as edges (e.g., microcode patch load, RMP update, major SMU state changes).
   - Update a small `SIMB_graph_root` maintained in PSP/SMU.

3. **SEV-SNP report**
   - Add a field for `SIMB_Root` (or a pointer to where it can be fetched).
   - Optionally provide a mechanism for the guest/VMM to supply a `guest_forensic_root` (as labbed in confsec-lab).

4. **Verifier side**
   - Continue existing SNP verification.
   - Add checks over `SIMB_Root`, SMID range, allowed microcode/firmware roots, and guest forensic statistics.

The confsec-lab codebase then serves as a **live harness** for experimenting with:

- Structure of the forensic hash chain.
- Policy over SMID and syscall footprints.
- Route graphs and parameter search.

All of this is in ~a few thousand lines of Rust and is easy to step through.

---

## 6. Why This Is a Relevant Hiring Signal

For a firmware / TEE / SEV engineer, this repo and SIMB brief show:

- Familiarity with their ecosystem (PSP, SEV-SNP, RMP, VMCB, attestation flows).
- A concrete extension idea (SIMB_Root + SMID Arena + transition graph) that fits into existing hardware/software boundaries.
- A working, reproducible lab:
  - CLI-driven runs (`host_demo`, `route_explorer`, `verifier_demo`).
  - JSON forensic logs and route trees.
  - A TEE abstraction that can later be backed by a real SEV-SNP Rust crate.

It is *not* meant as a replacement for SEV-SNP, and it is *not* a giant speculative redesign. It is a small, well-scoped proposal plus code that explores how to bind **internal transition history** and **guest behaviour** into something SEV/SNP verifiers can reason about.

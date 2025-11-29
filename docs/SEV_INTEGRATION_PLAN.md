# Integration Plan – confsec-lab and SEV/SNP-style Attestation

This document outlines how the confsec-lab prototype could integrate with a SEV/SNP-style confidential-computing platform. The goal is to show a realistic path from the existing Rust crates to:

- Real confidential VMs.
- Real attestation reports.
- Policy/telemetry that is verifiable by external parties.

## 1. Current state (Phase 1)

Today, confsec-lab runs entirely on a single machine without real SEV/SNP hardware:

- `conf_guest_runtime` and `conf_core` run in-process as the "guest".
- `conf_host_controller` acts as the "host" and generates `session_id` and `challenge`.
- `conf_forensic` records events and produces a forensic root.
- `conf_sev_stub` exposes a mock attestation client (`SevAttestationClient`) and report type (`SevReport`).

This is enough to:

- Demonstrate the flow of binding `challenge` and `forensic_root` to a session.
- Show how an attestation client API would be used.
- Keep the design ready for future wiring to real SEV/SNP crates or cloud APIs.

## 2. Target architecture with real confidential VMs

In a real SEV/SNP deployment, the flow would be:

1. **Host controller** starts a confidential VM via hypervisor APIs.
2. **Guest runtime** runs inside the VM and executes confsec-lab logic.
3. **Guest** or **host** requests an attestation report from the platform’s attestation service.
4. The report includes:
   - Platform and firmware measurements.
   - A guest-supplied field containing the forensic root.
5. A remote verifier checks both the hardware-level report and the forensic root.

The confsec-lab crates map onto this as follows:

- `conf_host_controller` ↔ host or control plane.
- `conf_guest_runtime` ↔ guest agent.
- `conf_forensic` ↔ guest-side evidence generator.
- `conf_sev_stub` ↔ attestation client and report abstraction.

## 3. conf_sev_stub API design

`conf_sev_stub` defines a minimal SEV/SNP-style attestation interface:

- `SevAttestationClient::new(endpoint: String)`
  - Represents a client that can talk to a local daemon or remote attestation service.

- `get_attestation_report(&self, challenge: &[u8]) -> Result<SevReport, AttestationError>`
  - In Phase 1, returns a mock `SevReport` whose `raw_report` is a hash of `challenge`.
  - In a real system, this would:
    - Call into a SEV/SNP library or cloud API.
    - Request a report embedding `challenge` as the report data.

- `verify_measurement(&self, report: &SevReport) -> Result<(), AttestationError>`
  - In Phase 1, simply checks a boolean flag.
  - In a real system, this would:
    - Verify the report’s signature using platform-provided public keys.
    - Check firmware and policy measurements against expected values.

- `embed_forensic_root(&self, report: &mut SevReport, forensic_root: &[u8; 32])`
  - In Phase 1, just stores `forensic_root` in `SevReport::forensic_root`.
  - In a real system, this would:
    - Place the forensic root into the report’s user data field or equivalent.

## 4. Step-by-step integration plan

### Step 1 – Host-side wiring (local mode)

- Extend `conf_host_controller` to:
  - Construct a `SevAttestationClient` with a placeholder endpoint.
  - Call `get_attestation_report(challenge)`.
  - Run a confsec-lab session to obtain `forensic_root`.
  - Call `embed_forensic_root(&mut report, &forensic_root_bytes)`.
  - Call `verify_measurement(&report)`.
  - Log or return both the report and forensic root.

This keeps all logic local but exercises the full intended API.

### Step 2 – Map to a real SEV/SNP crate

- Replace internals of `conf_sev_stub` with calls to an actual SEV/SNP Rust crate, for example:
  - Use a crate that:
    - Talks to the host’s SEV/SNP management layer.
    - Requests guest attestation reports with arbitrary report data.
    - Parses and verifies them.

- The `conf_sev_stub` API remains stable; only its implementation changes.

### Step 3 – Cloud integration

- For cloud platforms that offer SEV/SNP-style confidential VMs:
  - Use the provider’s attestation API from within `conf_sev_stub`:
    - Send `challenge` and optional guest data.
    - Receive an attestation token or report.
    - Verify it according to provider guidance.

- Embed the confsec-lab forensic root in guest data if the platform allows it, or include it in a side-channel (e.g., separate API call) that the verifier correlates with the report.

## 5. Verification story

With real SEV/SNP integration, a remote verifier would:

1. Receive:
   - An attestation report from `SevAttestationClient`.
   - A forensic root from confsec-lab.
2. Verify the attestation report:
   - Signature and certificate chain.
   - Platform/firmware measurements.
3. Extract or match the forensic root:
   - Check that it appears in the attested data field, or
   - Check that it matches a value bound to the session via a separate secure channel.
4. Optionally re-derive expected forensic roots for replay detection or deeper audits.

## 6. Limitations and future work

- Phase 1 does not perform real hardware attestation.
- The current `SevAttestationClient` is intentionally small and mock-based.
- Future improvements:
  - Plug in a concrete SEV/SNP crate or cloud attestation service.
  - Expand `SevReport` to model real report fields (policy, measurement, signature).
  - Add negative tests (e.g., invalid reports, modified forensic roots).

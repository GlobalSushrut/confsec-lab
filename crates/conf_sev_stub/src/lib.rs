use sha2::{Digest, Sha256};
use serde::Serialize;

#[derive(Debug)]
pub enum AttestationError {
    Transport,
    InvalidReport,
    VerificationFailed,
}

#[derive(Clone, Debug, Serialize)]
pub struct SevReport {
    pub raw_report: Vec<u8>,
    pub forensic_root: Option<[u8; 32]>,
    pub guest_os_hash: Option<[u8; 32]>,
    pub measurement_ok: bool,
    pub platform_info: String,
}

/// Generic attestation interface that confsec-lab uses.
///
/// In Phase 1 this is backed by a local stub; later it can be
/// implemented by a real SEV/SNP or cloud attestation client.
pub trait TeeAttestationApi {
    fn endpoint(&self) -> &str;

    fn get_report(&self, challenge: &[u8]) -> Result<SevReport, AttestationError>;

    fn embed_forensic_root(
        &self,
        report: &mut SevReport,
        forensic_root: &[u8; 32],
    );

    fn embed_guest_os_hash(
        &self,
        report: &mut SevReport,
        guest_os_hash: &[u8; 32],
    );

    fn verify(&self, report: &SevReport) -> Result<(), AttestationError>;
}

pub struct SevAttestationClient {
    endpoint: String,
}

impl SevAttestationClient {
    pub fn new(endpoint: String) -> Self {
        SevAttestationClient { endpoint }
    }
}

impl TeeAttestationApi for SevAttestationClient {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn get_report(&self, challenge: &[u8]) -> Result<SevReport, AttestationError> {
        let mut hasher = Sha256::new();
        hasher.update(challenge);
        let digest = hasher.finalize();
        let report = SevReport {
            raw_report: digest.to_vec(),
            forensic_root: None,
            guest_os_hash: None,
            measurement_ok: true,
            platform_info: "stub-platform".to_string(),
        };
        Ok(report)
    }

    fn embed_forensic_root(
        &self,
        report: &mut SevReport,
        forensic_root: &[u8; 32],
    ) {
        report.forensic_root = Some(*forensic_root);
    }

    fn embed_guest_os_hash(
        &self,
        report: &mut SevReport,
        guest_os_hash: &[u8; 32],
    ) {
        report.guest_os_hash = Some(*guest_os_hash);
    }

    fn verify(&self, report: &SevReport) -> Result<(), AttestationError> {
        if report.measurement_ok {
            Ok(())
        } else {
            Err(AttestationError::VerificationFailed)
        }
    }
}

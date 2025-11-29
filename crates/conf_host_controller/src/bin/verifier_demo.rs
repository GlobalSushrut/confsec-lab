use clap::Parser;
use conf_forensic::{ForensicEvent, ForensicLog};
use conf_sev_stub::{SevAttestationClient, TeeAttestationApi};
use std::fs;
use std::io;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "confsec-verifier", about = "Verify a confsec-lab session against simple SMID/syscall policies")] 
struct Cli {
    #[arg(long, default_value_t = 1)]
    session_id: u64,

    #[arg(long, default_value_t = String::from("target/confsec_logs"))]
    log_dir: String,

    /// Optional expected forensic root hex to compare against recomputed root
    #[arg(long)]
    expected_root: Option<String>,

    /// Maximum allowed syscall_counter in any SyscallSample
    #[arg(long, default_value_t = 200u64)]
    max_syscall_counter: u64,

    /// If set, enforce that the SMID in the log must equal this value
    #[arg(long)]
    allow_smid: Option<u64>,
}

fn main() {
    let cli = Cli::parse();

    match run(cli) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("verifier_demo error: {}", e);
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut path = PathBuf::from(&cli.log_dir);
    path.push(format!("session_{}.json", cli.session_id));

    let contents = fs::read_to_string(&path)?;
    let events: Vec<ForensicEvent> = serde_json::from_str(&contents)?;

    if events.is_empty() {
        return Err(Box::new(io::Error::new(
            io::ErrorKind::Other,
            "empty forensic log",
        )));
    }

    // Rebuild log and recompute root
    let mut log = ForensicLog::new();
    for ev in events.iter().cloned() {
        log.append(ev);
    }

    let root_hex = log.root_hex();

    // Extract SessionStart fields
    let (session_id, smid, challenge, guest_os_hash) = match &events[0] {
        ForensicEvent::SessionStart {
            session_id,
            smid,
            challenge,
            guest_os_hash,
        } => (*session_id, *smid, *challenge, *guest_os_hash),
        _ => {
            return Err(Box::new(io::Error::new(
                io::ErrorKind::Other,
                "first event is not SessionStart",
            )))
        }
    };

    // Syscall policy check
    let mut syscall_ok = true;
    for ev in &events {
        if let ForensicEvent::SyscallSample {
            syscall_counter, ..
        } = ev
        {
            if *syscall_counter > cli.max_syscall_counter {
                syscall_ok = false;
                break;
            }
        }
    }

    // SMID policy check
    let smid_ok = match cli.allow_smid {
        Some(allowed) => smid == allowed,
        None => true,
    };

    // Root check
    let root_ok = match &cli.expected_root {
        Some(exp) => exp == &root_hex,
        None => true,
    };

    // Attestation stub usage
    let sev_client = SevAttestationClient::new("local-stub-verifier".to_string());
    let api: &dyn TeeAttestationApi = &sev_client;
    let mut report = match api.get_report(&challenge) {
        Ok(r) => r,
        Err(e) => {
            return Err(Box::new(io::Error::new(
                io::ErrorKind::Other,
                format!("attestation get_report error: {:?}", e),
            )))
        }
    };
    api.embed_forensic_root(&mut report, &log.root);
    api.embed_guest_os_hash(&mut report, &guest_os_hash);
    let attestation_ok = api.verify(&report).is_ok();

    println!("verifier_session_id: {}", session_id);
    println!("verifier_smid: {}", smid);
    println!("verifier_root_hex: {}", root_hex);
    if let Some(exp) = cli.expected_root {
        println!("verifier_expected_root: {}", exp);
        println!("verifier_root_match: {}", root_ok);
    }
    println!("verifier_syscall_policy_ok: {}", syscall_ok);
    if let Some(allowed) = cli.allow_smid {
        println!("verifier_smid_policy_ok: {} (allowed = {})", smid_ok, allowed);
    } else {
        println!("verifier_smid_policy_ok: {} (no allowlist)", smid_ok);
    }
    println!("verifier_attestation_ok: {}", attestation_ok);

    Ok(())
}

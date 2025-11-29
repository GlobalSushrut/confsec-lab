use clap::Parser;
use conf_arena::SimpleBanditPolicy;
use conf_core::{Matrix, TransitionParams, Vector, VmStateMap};
use conf_guest_runtime::{run_session, GuestRuntime};
use conf_sev_stub::{SevAttestationClient, TeeAttestationApi};
use rand::RngCore;
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "confsec-host-demo", about = "Run a confsec-lab session and emit forensic logs")] 
struct Cli {
    #[arg(long, default_value_t = 1)]
    session_id: u64,

    #[arg(long, default_value_t = 32)]
    steps: u64,

    #[arg(long, default_value_t = 0.25)]
    mapping_scale: f32,

    #[arg(long, default_value_t = 1.0)]
    lambda: f32,

    #[arg(long, default_value_t = 0.1)]
    epsilon: f32,

    #[arg(long, default_value_t = String::from("target/confsec_logs"))]
    log_dir: String,

    #[arg(long, default_value_t = 1.0)]
    input0: f32,

    #[arg(long, default_value_t = -0.5)]
    input1: f32,
}

fn main() {
    let cli = Cli::parse();

    let session_id = cli.session_id;
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);

    let w1 = Matrix(vec![
        vec![0.1, -0.2],
        vec![0.3, 0.4],
    ]);
    let b1 = Vector(vec![0.0, 0.0]);
    let w2 = Matrix(vec![
        vec![-0.5, 0.2],
        vec![0.1, -0.3],
    ]);
    let b2 = Vector(vec![0.0, 0.0]);

    let map = VmStateMap::new(w1, b1, w2, b2);
    let policy = SimpleBanditPolicy { epsilon: cli.epsilon };
    let initial_params = TransitionParams {
        mapping_scale: cli.mapping_scale,
        lambda: cli.lambda,
    };
    let input = Vector(vec![cli.input0, cli.input1]);
    let steps = cli.steps;

    let root_hex = run_session(map, policy, initial_params.clone(), &input, steps, session_id, challenge);

    let map_for_log = VmStateMap::new(
        Matrix(vec![
            vec![0.1, -0.2],
            vec![0.3, 0.4],
        ]),
        Vector(vec![0.0, 0.0]),
        Matrix(vec![
            vec![-0.5, 0.2],
            vec![0.1, -0.3],
        ]),
        Vector(vec![0.0, 0.0]),
    );
    let policy_for_log = SimpleBanditPolicy { epsilon: cli.epsilon };
    let mut runtime = GuestRuntime::with_session(
        map_for_log,
        policy_for_log,
        initial_params,
        session_id,
        challenge,
    );
    for step in 0..steps {
        runtime.run_step(&input, step);
    }

    let events_debug = format!("{:?}", runtime.log.events);
    let events_json = runtime.log.events_json();

    let mut dir = PathBuf::from(&cli.log_dir);
    let _ = fs::create_dir_all(&dir);

    let mut debug_path = dir.clone();
    debug_path.push(format!("session_{}.log", session_id));
    let _ = fs::write(&debug_path, events_debug.as_bytes());

    let mut json_path = dir;
    json_path.push(format!("session_{}.json", session_id));
    let _ = fs::write(&json_path, events_json.as_bytes());

    let sev_client = SevAttestationClient::new("local-stub".to_string());
    let api: &dyn TeeAttestationApi = &sev_client;
    let mut report = api
        .get_report(&challenge)
        .expect("stub attestation report");
    api.embed_forensic_root(&mut report, &runtime.log.root);
    if let Some(guest_os_hash) = runtime.log.session_guest_os_hash() {
        api.embed_guest_os_hash(&mut report, &guest_os_hash);
        println!("guest_os_hash_hex: {}", hex::encode(guest_os_hash));
    }
    let verification = api.verify(&report);

    println!("session_id: {}", session_id);
    println!("challenge_hex: {}", hex::encode(challenge));
    println!("forensic_root: {}", root_hex);
    println!("log_debug_path: {}", debug_path.display());
    println!("log_json_path: {}", json_path.display());
    println!("attestation_endpoint: {}", api.endpoint());
    println!("attestation_measurement_ok: {}", report.measurement_ok);
    println!("attestation_verification: {:?}", verification);
}

use conf_arena::ArenaPolicy;
use conf_core::{MapId, PatchId, RegionId, TransitionMap, TransitionParams, Vector};
use conf_forensic::{ForensicEvent, ForensicLog};
use conf_kmod_stub::ConfSecStats;
use conf_patch::{apply_patch, PatchKind, PatchSpec};
use sha2::{Digest, Sha256};

pub struct GuestRuntime<M: TransitionMap, P: ArenaPolicy> {
    pub map: M,
    pub policy: P,
    pub log: ForensicLog,
    pub params: TransitionParams,
}

impl<M: TransitionMap, P: ArenaPolicy> GuestRuntime<M, P> {
    pub fn new(map: M, policy: P, initial_params: TransitionParams) -> Self {
        GuestRuntime {
            map,
            policy,
            log: ForensicLog::new(),
            params: initial_params,
        }
    }

    pub fn with_session(
        map: M,
        policy: P,
        initial_params: TransitionParams,
        session_id: u64,
        challenge: [u8; 32],
    ) -> Self {
        let guest_os_hash = compute_guest_os_hash();
        let smid = compute_smid(session_id);
        GuestRuntime {
            map,
            policy,
            log: ForensicLog::with_session(session_id, smid, challenge, guest_os_hash),
            params: initial_params,
        }
    }

    pub fn run_step(&mut self, input: &Vector, run_id: u64) {
        let map_id = self.map.id();
        self.log.append(ForensicEvent::RunStart {
            run_id,
            map_id,
            params: self.params.clone(),
        });

        let dense_output = self.map.eval_dense(input);

        // Simulated syscall/internal view per step
        let stats = ConfSecStats {
            syscall_counter: 100 + run_id,
            exec_counter: 5 + (run_id % 4),
        };
        self.log.append(ForensicEvent::SyscallSample {
            run_id,
            syscall_counter: stats.syscall_counter,
            exec_counter: stats.exec_counter,
        });

        if run_id == 10 {
            let patch = PatchSpec {
                id: PatchId(100),
                target_map: map_id,
                target_region: RegionId(1),
                kind: PatchKind::ScaleRegion { factor: 10.0 },
            };
            if apply_patch(&mut self.map, &patch).is_some() {
                self.log.append(ForensicEvent::PatchApplied {
                    run_id,
                    patch_id: patch.id,
                    map_id: patch.target_map,
                    region_id: patch.target_region,
                    kind: patch.kind.clone(),
                });
            }
        }

        let transitional_output = self.map.eval_transitional(input, &self.params);

        let diff = Vector(
            dense_output
                .0
                .iter()
                .zip(transitional_output.0.iter())
                .map(|(d, t)| t - d)
                .collect(),
        );

        self.log.append(ForensicEvent::RunResult {
            run_id,
            dense_output: dense_output.clone(),
            transitional_output: transitional_output.clone(),
            diff: diff.clone(),
        });

        let reward = -diff.0.iter().map(|v| v * v).sum::<f32>().sqrt();

        self.log.append(ForensicEvent::ArenaUpdate {
            step: run_id,
            reward,
            param_snapshot: self.params.clone(),
        });

        self.params = self.policy.next_params(&self.params, reward);
    }

    pub fn root_hex(&self) -> String {
        self.log.root_hex()
    }
}

pub fn run_session<M: TransitionMap, P: ArenaPolicy>(
    map: M,
    policy: P,
    initial_params: TransitionParams,
    input: &Vector,
    steps: u64,
    session_id: u64,
    challenge: [u8; 32],
) -> String {
    let mut runtime = GuestRuntime::with_session(map, policy, initial_params, session_id, challenge);
    for step in 0..steps {
        runtime.run_step(input, step);
    }
    runtime.root_hex()
}

fn compute_guest_os_hash() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"confsec_guest_os_stub_v1");
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn compute_smid(session_id: u64) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"confsec_smid_stub_v1");
    hasher.update(&session_id.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(out)
}

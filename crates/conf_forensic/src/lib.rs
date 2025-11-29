use conf_core::{MapId, PatchId, RegionId, TransitionParams, Vector};
use conf_patch::PatchKind;
use serde::{Serialize, Deserialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ForensicEvent {
    SessionStart {
        session_id: u64,
        smid: u64,
        challenge: [u8; 32],
        guest_os_hash: [u8; 32],
    },
    RunStart {
        run_id: u64,
        map_id: MapId,
        params: TransitionParams,
    },
    RunResult {
        run_id: u64,
        dense_output: Vector,
        transitional_output: Vector,
        diff: Vector,
    },
    PatchApplied {
        run_id: u64,
        patch_id: PatchId,
        map_id: MapId,
        region_id: RegionId,
        kind: PatchKind,
    },
    ArenaUpdate {
        step: u64,
        reward: f32,
        param_snapshot: TransitionParams,
    },
    SyscallSample {
        run_id: u64,
        syscall_counter: u64,
        exec_counter: u64,
    },
}

pub struct ForensicLog {
    pub events: Vec<ForensicEvent>,
    pub root: [u8; 32],
}

impl ForensicLog {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            root: [0u8; 32],
        }
    }

    pub fn with_session(session_id: u64, smid: u64, challenge: [u8; 32], guest_os_hash: [u8; 32]) -> Self {
        let mut log = Self::new();
        log.append(ForensicEvent::SessionStart { session_id, smid, challenge, guest_os_hash });
        log
    }

    pub fn append(&mut self, event: ForensicEvent) {
        let serialized = format!("{:?}", event);
        let mut hasher = Sha256::new();
        hasher.update(&self.root);
        hasher.update(serialized.as_bytes());
        let result = hasher.finalize();
        self.root.copy_from_slice(&result[..32]);
        self.events.push(event);
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root)
    }

    pub fn events_json(&self) -> String {
        serde_json::to_string_pretty(&self.events).unwrap_or_else(|_| "[]".to_string())
    }

    pub fn session_guest_os_hash(&self) -> Option<[u8; 32]> {
        self.events.iter().find_map(|e| {
            if let ForensicEvent::SessionStart { guest_os_hash, .. } = e {
                Some(*guest_os_hash)
            } else {
                None
            }
        })
    }

    pub fn session_smid(&self) -> Option<u64> {
        self.events.iter().find_map(|e| {
            if let ForensicEvent::SessionStart { smid, .. } = e {
                Some(*smid)
            } else {
                None
            }
        })
    }
}

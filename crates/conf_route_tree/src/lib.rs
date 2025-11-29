use conf_core::TransitionParams;
use conf_patch::PatchSpec;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct RouteNode {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub params: TransitionParams,
    pub forensic_root: [u8; 32],
    pub reward: f32,
}

#[derive(Clone, Debug, Serialize)]
pub enum RouteDecision {
    NoPatch,
    AppliedPatch(PatchSpec),
    ChangedParams(TransitionParams),
}

#[derive(Clone, Debug, Serialize)]
pub struct RouteTree {
    pub nodes: Vec<RouteNode>,
    pub edges: Vec<(u64, u64, RouteDecision)>,
}

impl RouteTree {
    pub fn new() -> Self {
        RouteTree {
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    pub fn add_node(&mut self, node: RouteNode) {
        self.nodes.push(node);
    }

    pub fn add_edge(&mut self, parent_id: u64, child_id: u64, decision: RouteDecision) {
        self.edges.push((parent_id, child_id, decision));
    }
}

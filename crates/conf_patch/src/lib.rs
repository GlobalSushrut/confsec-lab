use conf_core::{MapId, PatchId, RegionId, TransitionMap, Vector};
use serde::{Serialize, Deserialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PatchKind {
    ScaleRegion { factor: f32 },
    AddOffset { delta: f32 },
    Clamp { min: f32, max: f32 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchSpec {
    pub id: PatchId,
    pub target_map: MapId,
    pub target_region: RegionId,
    pub kind: PatchKind,
}

pub fn apply_patch<M: TransitionMap>(map: &mut M, spec: &PatchSpec) -> Option<()> {
    if map.id() != spec.target_map {
        return None;
    }
    let region_vec = map.get_region(spec.target_region)?;
    let mut new_vals = region_vec.0.clone();
    match spec.kind {
        PatchKind::ScaleRegion { factor } => {
            for v in &mut new_vals {
                *v *= factor;
            }
        }
        PatchKind::AddOffset { delta } => {
            for v in &mut new_vals {
                *v += delta;
            }
        }
        PatchKind::Clamp { min, max } => {
            for v in &mut new_vals {
                if *v < min {
                    *v = min;
                } else if *v > max {
                    *v = max;
                }
            }
        }
    }
    let new_vec = Vector(new_vals);
    map.set_region(spec.target_region, &new_vec);
    Some(())
}

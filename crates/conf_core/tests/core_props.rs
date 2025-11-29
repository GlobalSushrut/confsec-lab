use conf_core::{Matrix, TransitionMap, TransitionParams, Vector, VmStateMap, run_with_parity, MapId, RegionId};
use conf_patch::{PatchKind, PatchSpec, apply_patch};
use conf_forensic::{ForensicEvent, ForensicLog};

fn build_vm_state_map() -> VmStateMap {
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
    VmStateMap::new(w1, b1, w2, b2)
}

#[test]
fn parity_when_mapping_scale_is_one() {
    let mut map = build_vm_state_map();
    let input = Vector(vec![1.0, -0.5]);
    let params = TransitionParams { mapping_scale: 1.0, lambda: 1.0 };
    let result = run_with_parity(&mut map, &input, &params);
    for (d, t) in result.dense_output.0.iter().zip(result.transitional_output.0.iter()) {
        assert!((d - t).abs() < 1e-6);
    }
}

#[test]
fn patch_changes_region_and_output() {
    let mut map = build_vm_state_map();
    let input = Vector(vec![1.0, -0.5]);
    let params = TransitionParams { mapping_scale: 1.0, lambda: 1.0 };

    let _ = run_with_parity(&mut map, &input, &params);
    let before_region = map.get_region(RegionId(1)).unwrap();

    let patch = PatchSpec {
        id: conf_core::PatchId(1),
        target_map: MapId(0),
        target_region: RegionId(1),
        kind: PatchKind::ScaleRegion { factor: 10.0 },
    };
    apply_patch(&mut map, &patch).expect("patch should apply");

    let after_region = map.get_region(RegionId(1)).unwrap();
    assert_ne!(before_region.0, after_region.0);

    let result_after = run_with_parity(&mut map, &input, &params);
    assert_ne!(result_after.dense_output.0, result_after.transitional_output.0);
}

#[test]
fn different_challenges_produce_different_roots() {
    let mut log_a = ForensicLog::with_session(1, 99, [0u8; 32], [2u8; 32]);
    let mut log_b = ForensicLog::with_session(1, 99, [1u8; 32], [2u8; 32]);

    log_a.append(ForensicEvent::ArenaUpdate { step: 0, reward: 0.0, param_snapshot: TransitionParams { mapping_scale: 1.0, lambda: 1.0 } });
    log_b.append(ForensicEvent::ArenaUpdate { step: 0, reward: 0.0, param_snapshot: TransitionParams { mapping_scale: 1.0, lambda: 1.0 } });

    assert_ne!(log_a.root_hex(), log_b.root_hex());
}

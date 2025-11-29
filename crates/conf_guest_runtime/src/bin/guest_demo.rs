use conf_arena::{ArenaPolicy, SimpleBanditPolicy};
use conf_core::{Matrix, TransitionParams, Vector, VmStateMap};
use conf_guest_runtime::GuestRuntime;
use conf_kmod_stub::ConfSecStats;

fn main() {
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
    let policy = SimpleBanditPolicy { epsilon: 0.1 };
    let initial_params = policy.init_params();
    let mut runtime = GuestRuntime::new(map, policy, initial_params);

    let stats = ConfSecStats {
        syscall_counter: 100,
        exec_counter: 5,
    };
    let input = Vector(stats.as_vector());

    for step in 0u64..32 {
        runtime.run_step(&input, step);
    }

    println!("{}", runtime.root_hex());
}

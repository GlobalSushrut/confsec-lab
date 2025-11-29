use clap::Parser;
use conf_arena::SimpleBanditPolicy;
use conf_core::{Matrix, TransitionParams, Vector, VmStateMap};
use conf_forensic::ForensicEvent;
use conf_guest_runtime::GuestRuntime;
use conf_route_tree::{RouteDecision, RouteNode, RouteTree};
use rand::RngCore;
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "confsec-route-explorer", about = "Explore a tree of policy routes and emit a RouteTree JSON")] 
struct Cli {
    #[arg(long, default_value_t = 2)]
    depth: u32,

    #[arg(long, default_value_t = 2)]
    branching: u32,

    #[arg(long, default_value_t = 32)]
    steps: u64,

    #[arg(long, default_value_t = 0.25)]
    mapping_scale: f32,

    #[arg(long, default_value_t = 1.0)]
    lambda: f32,

    #[arg(long, default_value_t = 0.1)]
    epsilon: f32,

    #[arg(long, default_value_t = String::from("target/confsec_routes"))]
    out_dir: String,
}

fn main() {
    let cli = Cli::parse();

    let mut tree = RouteTree::new();
    let mut next_id: u64 = 0;

    // Root node
    let root_params = TransitionParams {
        mapping_scale: cli.mapping_scale,
        lambda: cli.lambda,
    };
    let root_node = run_node(next_id, None, root_params.clone(), cli.steps, cli.epsilon);
    tree.add_node(root_node);
    next_id += 1;

    // BFS-style exploration of parameter branches
    let mut frontier: Vec<(u64, TransitionParams, u32)> = vec![(0, root_params, 0)];

    while let Some((node_id, params, depth)) = frontier.pop() {
        if depth >= cli.depth {
            continue;
        }

        // For each branching factor, create a child with modified params
        for b in 0..cli.branching {
            let mut child_params = params.clone();
            // Simple example: scale mapping_scale by (1.0 + 0.1 * branch_index)
            let factor = 1.0 + 0.1 * (b as f32);
            child_params.mapping_scale *= factor;

            let child_id = next_id;
            next_id += 1;

            let child_node = run_node(child_id, Some(node_id), child_params.clone(), cli.steps, cli.epsilon);
            tree.add_node(child_node);

            let decision = if (factor - 1.0).abs() < 1e-6 {
                RouteDecision::NoPatch
            } else {
                RouteDecision::ChangedParams(child_params.clone())
            };

            tree.add_edge(node_id, child_id, decision);
            frontier.push((child_id, child_params, depth + 1));
        }
    }

    let json = serde_json::to_string_pretty(&tree).expect("serialize RouteTree");

    let mut dir = PathBuf::from(&cli.out_dir);
    let _ = fs::create_dir_all(&dir);
    dir.push("routes.json");
    let _ = fs::write(&dir, json.as_bytes());

    println!("route_tree_path: {}", dir.display());
}

fn run_node(
    id: u64,
    parent_id: Option<u64>,
    params: TransitionParams,
    steps: u64,
    epsilon: f32,
) -> RouteNode {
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
    let policy = SimpleBanditPolicy { epsilon };
    let input = Vector(vec![1.0, -0.5]);

    let mut runtime = GuestRuntime::with_session(map, policy, params.clone(), id, challenge);
    for step in 0..steps {
        runtime.run_step(&input, step);
    }

    let root = runtime.log.root;
    let mut last_reward = 0.0;
    for ev in &runtime.log.events {
        if let ForensicEvent::ArenaUpdate { reward, .. } = ev {
            last_reward = *reward;
        }
    }

    RouteNode {
        id,
        parent_id,
        params,
        forensic_root: root,
        reward: last_reward,
    }
}

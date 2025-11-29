use std::cell::RefCell;
use serde::{Serialize, Deserialize};

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct MapId(pub u32);

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegionId(pub u32);

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchId(pub u32);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitionParams {
    pub mapping_scale: f32,
    pub lambda: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vector(pub Vec<f32>);

#[derive(Clone, Debug)]
pub struct Matrix(pub Vec<Vec<f32>>);

pub trait TransitionMap {
    fn id(&self) -> MapId;
    fn eval_dense(&self, input: &Vector) -> Vector;
    fn eval_transitional(&self, input: &Vector, params: &TransitionParams) -> Vector;
    fn get_region(&self, region: RegionId) -> Option<Vector>;
    fn set_region(&mut self, region: RegionId, value: &Vector);
}

#[derive(Clone, Debug)]
pub struct TransitionRunResult {
    pub dense_output: Vector,
    pub transitional_output: Vector,
    pub diff: Vector,
}

pub fn run_with_parity<M: TransitionMap>(
    map: &mut M,
    input: &Vector,
    params: &TransitionParams,
) -> TransitionRunResult {
    let dense = map.eval_dense(input);
    let trans = map.eval_transitional(input, params);
    let diff = Vector(
        dense
            .0
            .iter()
            .zip(trans.0.iter())
            .map(|(d, t)| t - d)
            .collect(),
    );
    TransitionRunResult {
        dense_output: dense,
        transitional_output: trans,
        diff,
    }
}

pub struct VmStateMap {
    pub input_dim: usize,
    pub hidden_dim: usize,
    pub output_dim: usize,
    pub w1: Matrix,
    pub b1: Vector,
    pub w2: Matrix,
    pub b2: Vector,
    id: MapId,
    last_hidden_pre: RefCell<Option<Vector>>,
    last_hidden_post: RefCell<Option<Vector>>,
    last_output: RefCell<Option<Vector>>,
}

impl VmStateMap {
    pub fn new(w1: Matrix, b1: Vector, w2: Matrix, b2: Vector) -> Self {
        let input_dim = w1.0.get(0).map(|row| row.len()).unwrap_or(0);
        let hidden_dim = w1.0.len();
        let output_dim = w2.0.len();
        VmStateMap {
            input_dim,
            hidden_dim,
            output_dim,
            w1,
            b1,
            w2,
            b2,
            id: MapId(0),
            last_hidden_pre: RefCell::new(None),
            last_hidden_post: RefCell::new(None),
            last_output: RefCell::new(None),
        }
    }

    fn mat_vec_mul(m: &Matrix, v: &Vector) -> Vector {
        let mut out = Vec::with_capacity(m.0.len());
        for row in &m.0 {
            let mut acc = 0.0f32;
            for (a, b) in row.iter().zip(v.0.iter()) {
                acc += a * b;
            }
            out.push(acc);
        }
        Vector(out)
    }

    fn add_vec(a: &Vector, b: &Vector) -> Vector {
        Vector(
            a.0
                .iter()
                .zip(b.0.iter())
                .map(|(x, y)| x + y)
                .collect(),
        )
    }

    fn relu(v: &Vector) -> Vector {
        Vector(v.0.iter().map(|x| if *x > 0.0 { *x } else { 0.0 }).collect())
    }
}

impl TransitionMap for VmStateMap {
    fn id(&self) -> MapId {
        self.id
    }

    fn eval_dense(&self, input: &Vector) -> Vector {
        let hidden_pre = Self::add_vec(&Self::mat_vec_mul(&self.w1, input), &self.b1);
        let hidden_post = Self::relu(&hidden_pre);
        let output = Self::add_vec(&Self::mat_vec_mul(&self.w2, &hidden_post), &self.b2);
        *self.last_hidden_pre.borrow_mut() = Some(hidden_pre.clone());
        *self.last_hidden_post.borrow_mut() = Some(hidden_post.clone());
        *self.last_output.borrow_mut() = Some(output.clone());
        output
    }

    fn eval_transitional(&self, input: &Vector, params: &TransitionParams) -> Vector {
        let hidden_post = if let Some(v) = self.last_hidden_post.borrow().clone() {
            v
        } else {
            let hidden_pre = Self::add_vec(&Self::mat_vec_mul(&self.w1, input), &self.b1);
            Self::relu(&hidden_pre)
        };
        let mut output = Self::add_vec(&Self::mat_vec_mul(&self.w2, &hidden_post), &self.b2);
        if params.mapping_scale != 1.0 {
            for x in &mut output.0 {
                *x *= params.mapping_scale;
            }
        }
        *self.last_output.borrow_mut() = Some(output.clone());
        output
    }

    fn get_region(&self, region: RegionId) -> Option<Vector> {
        match region.0 {
            0 => self.last_hidden_pre.borrow().clone(),
            1 => self.last_hidden_post.borrow().clone(),
            2 => self.last_output.borrow().clone(),
            _ => None,
        }
    }

    fn set_region(&mut self, region: RegionId, value: &Vector) {
        match region.0 {
            0 => {
                *self.last_hidden_pre.borrow_mut() = Some(value.clone());
            }
            1 => {
                *self.last_hidden_post.borrow_mut() = Some(value.clone());
            }
            2 => {
                *self.last_output.borrow_mut() = Some(value.clone());
            }
            _ => {}
        }
    }
}

//! Optimal ate pairing on BLS12-381, following arkworks' `Bls12` model step for step.
//!
//! G2 arguments are either host constants (prepared off-circuit with arkworks) or
//! circuit points whose line coefficients are derived in-circuit with the same
//! homogeneous-projective doubling and addition steps.

use ark_ec::bls12::G2Prepared;
use ark_ff::{AdditiveGroup, Field};
use circuit_component_macro::component;

use super::{
    curve::Projective,
    fp::{self, ArkFp},
    fp2::{ArkFp2, Fp2, not},
    fp12::{Fp12, X_ABS},
    g2::{ArkG2Affine, G2},
};
use crate::{
    CircuitContext, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    gadgets::bigint::BigIntWires,
};

/// One Miller loop line: `(c0, c1, c2)` in arkworks' M-type order.
#[derive(Clone, Debug)]
pub struct LineCoeffs {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

/// State after one doubling or addition step: the running point and the line through it.
#[derive(Clone, Debug)]
pub struct LineStep {
    pub r: G2,
    pub line: LineCoeffs,
}

impl WiresObject for LineStep {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [
            self.r.to_wires_vec(),
            self.line.c0.to_wires_vec(),
            self.line.c1.to_wires_vec(),
            self.line.c2.to_wires_vec(),
        ]
        .concat()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            r: self.r.clone_from(wire_gen),
            line: LineCoeffs {
                c0: self.line.c0.clone_from(wire_gen),
                c1: self.line.c1.clone_from(wire_gen),
                c2: self.line.c2.clone_from(wire_gen),
            },
        }
    }
}

impl FromWires for LineStep {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let g = G2::ARITY;
        let f = Fp2::ARITY;
        (wires.len() >= Self::ARITY).then(|| Self {
            r: G2::from_wires(&wires[..g]).unwrap(),
            line: LineCoeffs {
                c0: Fp2::from_wires(&wires[g..g + f]).unwrap(),
                c1: Fp2::from_wires(&wires[g + f..g + 2 * f]).unwrap(),
                c2: Fp2::from_wires(&wires[g + 2 * f..g + 3 * f]).unwrap(),
            },
        })
    }
}

impl WiresArity for LineStep {
    const ARITY: usize = G2::ARITY + 3 * Fp2::ARITY;
}

fn two_inv() -> ArkFp {
    ArkFp::ONE.double().inverse().unwrap()
}

fn coeff_b() -> ArkFp2 {
    ArkFp2::new(ArkFp::from(4u32), ArkFp::from(4u32))
}

/// `G2HomProjective::double_in_place`, M-type: line `(i, 3j, -h)`.
#[component]
pub fn double_step<C: CircuitContext>(circuit: &mut C, r: &G2) -> LineStep {
    let two_inv = two_inv();
    let xy = Fp2::mul(circuit, &r.x, &r.y);
    let a = Fp2::mul_by_constant_fp(circuit, &xy, &two_inv);
    let b = Fp2::square(circuit, &r.y);
    let c = Fp2::square(circuit, &r.z);
    let c3 = Fp2::triple(circuit, &c);
    let e = Fp2::mul_by_constant(circuit, &c3, &coeff_b());
    let f = Fp2::triple(circuit, &e);
    let g = Fp2::add(circuit, &b, &f);
    let g = Fp2::mul_by_constant_fp(circuit, &g, &two_inv);
    let h = {
        let s = Fp2::add(circuit, &r.y, &r.z);
        let s = Fp2::square(circuit, &s);
        let bc = Fp2::add(circuit, &b, &c);
        Fp2::sub(circuit, &s, &bc)
    };
    let i = Fp2::sub(circuit, &e, &b);
    let j = Fp2::square(circuit, &r.x);
    let e_square = Fp2::square(circuit, &e);

    let b_minus_f = Fp2::sub(circuit, &b, &f);
    let x = Fp2::mul(circuit, &a, &b_minus_f);
    let g2 = Fp2::square(circuit, &g);
    let e3 = Fp2::triple(circuit, &e_square);
    let y = Fp2::sub(circuit, &g2, &e3);
    let z = Fp2::mul(circuit, &b, &h);

    LineStep {
        r: Projective { x, y, z },
        line: LineCoeffs {
            c0: i,
            c1: Fp2::triple(circuit, &j),
            c2: Fp2::neg(circuit, &h),
        },
    }
}

/// `G2HomProjective::add_in_place` with affine `q`, M-type: line `(j, -theta, lambda)`.
#[component]
pub fn add_step<C: CircuitContext>(circuit: &mut C, r: &G2, qx: &Fp2, qy: &Fp2) -> LineStep {
    let qy_z = Fp2::mul(circuit, qy, &r.z);
    let theta = Fp2::sub(circuit, &r.y, &qy_z);
    let qx_z = Fp2::mul(circuit, qx, &r.z);
    let lambda = Fp2::sub(circuit, &r.x, &qx_z);
    let c = Fp2::square(circuit, &theta);
    let d = Fp2::square(circuit, &lambda);
    let e = Fp2::mul(circuit, &lambda, &d);
    let f = Fp2::mul(circuit, &r.z, &c);
    let g = Fp2::mul(circuit, &r.x, &d);
    let h = {
        let ef = Fp2::add(circuit, &e, &f);
        let g2 = Fp2::double(circuit, &g);
        Fp2::sub(circuit, &ef, &g2)
    };
    let x = Fp2::mul(circuit, &lambda, &h);
    let y = {
        let gh = Fp2::sub(circuit, &g, &h);
        let t = Fp2::mul(circuit, &theta, &gh);
        let ey = Fp2::mul(circuit, &e, &r.y);
        Fp2::sub(circuit, &t, &ey)
    };
    let z = Fp2::mul(circuit, &r.z, &e);
    let j = {
        let a = Fp2::mul(circuit, &theta, qx);
        let b = Fp2::mul(circuit, &lambda, qy);
        Fp2::sub(circuit, &a, &b)
    };

    LineStep {
        r: Projective { x, y, z },
        line: LineCoeffs {
            c0: j,
            c1: Fp2::neg(circuit, &theta),
            c2: lambda,
        },
    }
}

/// Bits of `|x|` after the leading one, most significant first.
fn loop_bits() -> impl Iterator<Item = bool> {
    (0..63).rev().map(|i| (X_ABS >> i) & 1 == 1)
}

/// In-circuit equivalent of `G2Prepared::from(q)` for an affine circuit point.
pub fn prepare_g2<C: CircuitContext>(circuit: &mut C, qx: &Fp2, qy: &Fp2) -> Vec<LineCoeffs> {
    let mut r = G2::from_affine(qx.clone(), qy.clone());
    let mut lines = Vec::new();
    for bit in loop_bits() {
        let step = double_step(circuit, &r);
        r = step.r;
        lines.push(step.line);
        if bit {
            let step = add_step(circuit, &r, qx, qy);
            r = step.r;
            lines.push(step.line);
        }
    }
    lines
}

/// A G2 argument of the Miller loop.
pub enum G2Arg {
    /// Host constant; its lines are computed off-circuit.
    Constant(ArkG2Affine),
    /// Affine circuit point.
    Wires(Fp2, Fp2),
}

enum Lines {
    Constant(std::vec::IntoIter<(ArkFp2, ArkFp2, ArkFp2)>),
    Wires(std::vec::IntoIter<LineCoeffs>),
}

/// `f * line(P)` for a circuit line: `c2 *= P.y`, `c1 *= P.x`, then sparse `mul_by_014`.
#[component]
pub fn ell<C: CircuitContext>(
    circuit: &mut C,
    f: &Fp12,
    c0: &Fp2,
    c1: &Fp2,
    c2: &Fp2,
    px: &BigIntWires,
    py: &BigIntWires,
) -> Fp12 {
    let c2 = Fp2::mul_by_fp(circuit, c2, py);
    let c1 = Fp2::mul_by_fp(circuit, c1, px);
    Fp12::mul_by_014(circuit, f, c0, &c1, &c2)
}

/// `f * line(P)` for a constant line.
pub fn ell_constant<C: CircuitContext>(
    circuit: &mut C,
    f: &Fp12,
    coeffs: &(ArkFp2, ArkFp2, ArkFp2),
    px: &BigIntWires,
    py: &BigIntWires,
) -> Fp12 {
    let (c0, c1, c2) = coeffs;
    let scale = |circuit: &mut C, c: &ArkFp2, p: &BigIntWires| Fp2 {
        c0: fp::mul_by_constant(circuit, p, &c.c0),
        c1: fp::mul_by_constant(circuit, p, &c.c1),
    };
    let c2 = scale(circuit, c2, py);
    let c1 = scale(circuit, c1, px);
    Fp12::mul_by_014(circuit, f, &Fp2::constant(c0), &c1, &c2)
}

/// Multi Miller loop over affine G1 points `(x, y)` and G2 arguments; matches
/// `Bls12::multi_miller_loop` when no argument is the identity.
pub fn multi_miller_loop<C: CircuitContext>(
    circuit: &mut C,
    g1: &[(BigIntWires, BigIntWires)],
    g2: Vec<G2Arg>,
) -> Fp12 {
    assert_eq!(g1.len(), g2.len());
    let mut lines: Vec<Lines> = g2
        .into_iter()
        .map(|q| match q {
            G2Arg::Constant(q) => Lines::Constant(
                G2Prepared::<ark_bls12_381::Config>::from(q)
                    .ell_coeffs
                    .into_iter(),
            ),
            G2Arg::Wires(x, y) => Lines::Wires(prepare_g2(circuit, &x, &y).into_iter()),
        })
        .collect();

    let mut f = Fp12::one();
    let mut apply = |circuit: &mut C, f: Fp12| {
        let mut f = f;
        for ((px, py), lines) in g1.iter().zip(lines.iter_mut()) {
            f = match lines {
                Lines::Constant(it) => ell_constant(circuit, &f, &it.next().unwrap(), px, py),
                Lines::Wires(it) => {
                    let l = it.next().unwrap();
                    ell(circuit, &f, &l.c0, &l.c1, &l.c2, px, py)
                }
            };
        }
        f
    };
    for (i, bit) in loop_bits().enumerate() {
        // the first square acts on 1
        if i > 0 {
            f = Fp12::square(circuit, &f);
        }
        f = apply(circuit, f);
        if bit {
            f = apply(circuit, f);
        }
    }
    // x < 0
    Fp12::conjugate(circuit, &f)
}

/// `Bls12::final_exponentiation`; the flag is set iff `f` is invertible.
pub fn final_exponentiation<C: CircuitContext>(circuit: &mut C, f: &Fp12) -> (Fp12, WireId) {
    let is_zero = Fp12::is_zero(circuit, f);
    let invertible = not(circuit, is_zero);

    // easy part: f^((p^6 - 1)(p^2 + 1))
    let f1 = Fp12::conjugate(circuit, f);
    let f2 = Fp12::inverse(circuit, f);
    let r = Fp12::mul(circuit, &f1, &f2);
    let f2 = r.clone();
    let r = Fp12::frobenius(circuit, &r, 2);
    let r = Fp12::mul(circuit, &r, &f2);

    // hard part
    let y0 = Fp12::cyclotomic_square(circuit, &r);
    let y1 = Fp12::exp_by_x(circuit, &r);
    let y2 = Fp12::conjugate(circuit, &r);
    let y1 = Fp12::mul(circuit, &y1, &y2);
    let y2 = Fp12::exp_by_x(circuit, &y1);
    let y1 = Fp12::conjugate(circuit, &y1);
    let y1 = Fp12::mul(circuit, &y1, &y2);
    let y2 = Fp12::exp_by_x(circuit, &y1);
    let y1 = Fp12::frobenius(circuit, &y1, 1);
    let y1 = Fp12::mul(circuit, &y1, &y2);
    let r = Fp12::mul(circuit, &r, &y0);
    let y0 = Fp12::exp_by_x(circuit, &y1);
    let y2 = Fp12::exp_by_x(circuit, &y0);
    let y0 = Fp12::frobenius(circuit, &y1, 2);
    let y1 = Fp12::conjugate(circuit, &y1);
    let y1 = Fp12::mul(circuit, &y1, &y2);
    let y1 = Fp12::mul(circuit, &y1, &y0);
    let r = Fp12::mul(circuit, &r, &y1);

    (r, invertible)
}

#[cfg(test)]
mod tests {
    use ark_ec::{CurveGroup, PrimeGroup, bls12::Bls12Config, pairing::Pairing};
    use ark_ff::UniformRand;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::{
        fp12::ArkFp12,
        g1::{ArkFr, ArkG1},
        g2::ArkG2,
        test_utils::{
            flatten_fp2, flatten_fp12, fp12_limbs, run_fp_circuit, unflatten_fp2, unflatten_fp12,
            wires_fp12,
        },
    };

    type Bls = ark_bls12_381::Bls12_381;

    #[test]
    fn test_prepare_g2_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(61);
        let q = (ArkG2::generator() * ArkFr::rand(&mut rng)).into_affine();
        let out = run_fp_circuit(&flatten_fp2(&[q.x, q.y]), |c, w| {
            let qx = Fp2 {
                c0: w[0].clone(),
                c1: w[1].clone(),
            };
            let qy = Fp2 {
                c0: w[2].clone(),
                c1: w[3].clone(),
            };
            prepare_g2(c, &qx, &qy)
                .into_iter()
                .flat_map(|l| [l.c0.c0, l.c0.c1, l.c1.c0, l.c1.c1, l.c2.c0, l.c2.c1])
                .collect()
        });
        let want: Vec<ArkFp2> = G2Prepared::<ark_bls12_381::Config>::from(q)
            .ell_coeffs
            .into_iter()
            .flat_map(|(a, b, c)| [a, b, c])
            .collect();
        assert_eq!(unflatten_fp2(&out), want);
    }

    #[test]
    fn test_miller_loop_and_final_exp_match_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(62);
        let p1 = ArkG1::rand(&mut rng).into_affine();
        let p2 = ArkG1::rand(&mut rng).into_affine();
        let q1 = ArkG2::rand(&mut rng).into_affine();
        let q2 = ArkG2::rand(&mut rng).into_affine();

        let mut inputs = vec![p1.x, p1.y, p2.x, p2.y];
        inputs.extend(flatten_fp2(&[q1.x, q1.y]));
        let out = run_fp_circuit(&inputs, |c, w| {
            let q1 = G2Arg::Wires(
                Fp2 {
                    c0: w[4].clone(),
                    c1: w[5].clone(),
                },
                Fp2 {
                    c0: w[6].clone(),
                    c1: w[7].clone(),
                },
            );
            let ml = multi_miller_loop(
                c,
                &[(w[0].clone(), w[1].clone()), (w[2].clone(), w[3].clone())],
                vec![q1, G2Arg::Constant(q2)],
            );
            let (fe, _) = final_exponentiation(c, &ml);
            [fp12_limbs(&ml), fp12_limbs(&fe)].concat()
        });
        let ml = Bls::multi_miller_loop([p1, p2], [q1, q2]);
        let fe = Bls::final_exponentiation(ml).unwrap().0;
        assert_eq!(unflatten_fp12(&out), vec![ml.0, fe]);
    }

    #[test]
    fn test_final_exp_alone_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(63);
        let f = ArkFp12::rand(&mut rng);
        let out = run_fp_circuit(&flatten_fp12(&[f]), |c, w| {
            let x = wires_fp12(w);
            let (fe, _) = final_exponentiation(c, &x[0]);
            fp12_limbs(&fe)
        });
        let want = <ark_bls12_381::Config as Bls12Config>::final_exponentiation(
            ark_ec::pairing::MillerLoopOutput(f),
        )
        .unwrap()
        .0;
        assert_eq!(unflatten_fp12(&out), vec![want]);
    }
}

//! Fp6 = Fp2[v] / (v^3 - (1 + u)).

use ark_ff::{AdditiveGroup, Fp6Config};
use circuit_component_macro::component;

use super::fp2::{ArkFp2, Fp2, and_all};
use crate::{
    CircuitContext, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
};

pub type ArkFp6 = ark_bls12_381::Fq6;

#[derive(Clone, Debug)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

impl WiresObject for Fp6 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [
            self.c0.to_wires_vec(),
            self.c1.to_wires_vec(),
            self.c2.to_wires_vec(),
        ]
        .concat()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            c0: self.c0.clone_from(wire_gen),
            c1: self.c1.clone_from(wire_gen),
            c2: self.c2.clone_from(wire_gen),
        }
    }
}

impl FromWires for Fp6 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let n = Fp2::ARITY;
        (wires.len() >= Self::ARITY).then(|| Self {
            c0: Fp2::from_wires(&wires[..n]).unwrap(),
            c1: Fp2::from_wires(&wires[n..2 * n]).unwrap(),
            c2: Fp2::from_wires(&wires[2 * n..3 * n]).unwrap(),
        })
    }
}

impl WiresArity for Fp6 {
    const ARITY: usize = 3 * Fp2::ARITY;
}

impl Fp6 {
    pub fn new(mut issue: impl FnMut() -> WireId) -> Self {
        Self {
            c0: Fp2::new(&mut issue),
            c1: Fp2::new(&mut issue),
            c2: Fp2::new(&mut issue),
        }
    }

    pub fn constant(a: &ArkFp6) -> Self {
        Self {
            c0: Fp2::constant(&a.c0),
            c1: Fp2::constant(&a.c1),
            c2: Fp2::constant(&a.c2),
        }
    }

    pub fn zero() -> Self {
        Self::constant(&ArkFp6::ZERO)
    }

    fn map2<C: CircuitContext>(
        circuit: &mut C,
        a: &Self,
        b: &Self,
        f: impl Fn(&mut C, &Fp2, &Fp2) -> Fp2,
    ) -> Self {
        Self {
            c0: f(circuit, &a.c0, &b.c0),
            c1: f(circuit, &a.c1, &b.c1),
            c2: f(circuit, &a.c2, &b.c2),
        }
    }

    fn map<C: CircuitContext>(circuit: &mut C, a: &Self, f: impl Fn(&mut C, &Fp2) -> Fp2) -> Self {
        Self {
            c0: f(circuit, &a.c0),
            c1: f(circuit, &a.c1),
            c2: f(circuit, &a.c2),
        }
    }

    pub fn add<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self::map2(circuit, a, b, Fp2::add)
    }

    pub fn sub<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self::map2(circuit, a, b, Fp2::sub)
    }

    pub fn neg<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self::map(circuit, a, Fp2::neg)
    }

    pub fn double<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self::map(circuit, a, Fp2::double)
    }

    /// Multiply by `v`: `(xi c2, c0, c1)`.
    pub fn mul_by_nonresidue<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: Fp2::mul_by_nonresidue(circuit, &a.c2),
            c1: a.c0.clone(),
            c2: a.c1.clone(),
        }
    }

    pub fn mul_by_fp2<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Fp2) -> Self {
        Self::map(circuit, a, |c, x| Fp2::mul(c, x, b))
    }

    pub fn mul_by_constant_fp2<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp2) -> Self {
        Self::map(circuit, a, |c, x| Fp2::mul_by_constant(c, x, b))
    }

    /// Karatsuba over the cubic extension: six Fp2 products.
    #[component]
    pub fn mul<C: CircuitContext>(circuit: &mut C, a: &Fp6, b: &Fp6) -> Fp6 {
        let ad = Fp2::mul(circuit, &a.c0, &b.c0);
        let be = Fp2::mul(circuit, &a.c1, &b.c1);
        let cf = Fp2::mul(circuit, &a.c2, &b.c2);

        let x = {
            let l = Fp2::add(circuit, &a.c1, &a.c2);
            let r = Fp2::add(circuit, &b.c1, &b.c2);
            let p = Fp2::mul(circuit, &l, &r);
            let p = Fp2::sub(circuit, &p, &be);
            Fp2::sub(circuit, &p, &cf)
        };
        let y = {
            let l = Fp2::add(circuit, &a.c0, &a.c1);
            let r = Fp2::add(circuit, &b.c0, &b.c1);
            let p = Fp2::mul(circuit, &l, &r);
            let p = Fp2::sub(circuit, &p, &ad);
            Fp2::sub(circuit, &p, &be)
        };
        let z = {
            let l = Fp2::add(circuit, &a.c0, &a.c2);
            let r = Fp2::add(circuit, &b.c0, &b.c2);
            let p = Fp2::mul(circuit, &l, &r);
            let p = Fp2::sub(circuit, &p, &ad);
            let p = Fp2::add(circuit, &p, &be);
            Fp2::sub(circuit, &p, &cf)
        };

        let x_nr = Fp2::mul_by_nonresidue(circuit, &x);
        let cf_nr = Fp2::mul_by_nonresidue(circuit, &cf);
        Fp6 {
            c0: Fp2::add(circuit, &ad, &x_nr),
            c1: Fp2::add(circuit, &y, &cf_nr),
            c2: z,
        }
    }

    /// CH-SQR2.
    #[component]
    pub fn square<C: CircuitContext>(circuit: &mut C, a: &Fp6) -> Fp6 {
        let s0 = Fp2::square(circuit, &a.c0);
        let ab = Fp2::mul(circuit, &a.c0, &a.c1);
        let s1 = Fp2::double(circuit, &ab);
        let t = Fp2::sub(circuit, &a.c0, &a.c1);
        let t = Fp2::add(circuit, &t, &a.c2);
        let s2 = Fp2::square(circuit, &t);
        let bc = Fp2::mul(circuit, &a.c1, &a.c2);
        let s3 = Fp2::double(circuit, &bc);
        let s4 = Fp2::square(circuit, &a.c2);

        let s3_nr = Fp2::mul_by_nonresidue(circuit, &s3);
        let s4_nr = Fp2::mul_by_nonresidue(circuit, &s4);
        let c2 = Fp2::add(circuit, &s1, &s2);
        let c2 = Fp2::add(circuit, &c2, &s3);
        let c2 = Fp2::sub(circuit, &c2, &s0);
        let c2 = Fp2::sub(circuit, &c2, &s4);
        Fp6 {
            c0: Fp2::add(circuit, &s0, &s3_nr),
            c1: Fp2::add(circuit, &s1, &s4_nr),
            c2,
        }
    }

    /// `a * (b0 + b1 v)`
    #[component]
    pub fn mul_by_01<C: CircuitContext>(circuit: &mut C, a: &Fp6, b0: &Fp2, b1: &Fp2) -> Fp6 {
        let a_a = Fp2::mul(circuit, &a.c0, b0);
        let b_b = Fp2::mul(circuit, &a.c1, b1);

        let t1 = {
            let tmp = Fp2::add(circuit, &a.c1, &a.c2);
            let t = Fp2::mul(circuit, b1, &tmp);
            let t = Fp2::sub(circuit, &t, &b_b);
            let t = Fp2::mul_by_nonresidue(circuit, &t);
            Fp2::add(circuit, &t, &a_a)
        };
        let t3 = {
            let tmp = Fp2::add(circuit, &a.c0, &a.c2);
            let t = Fp2::mul(circuit, b0, &tmp);
            let t = Fp2::sub(circuit, &t, &a_a);
            Fp2::add(circuit, &t, &b_b)
        };
        let t2 = {
            let s = Fp2::add(circuit, b0, b1);
            let tmp = Fp2::add(circuit, &a.c0, &a.c1);
            let t = Fp2::mul(circuit, &s, &tmp);
            let t = Fp2::sub(circuit, &t, &a_a);
            Fp2::sub(circuit, &t, &b_b)
        };
        Fp6 {
            c0: t1,
            c1: t2,
            c2: t3,
        }
    }

    /// `a * (b1 v)`
    #[component]
    pub fn mul_by_1<C: CircuitContext>(circuit: &mut C, a: &Fp6, b1: &Fp2) -> Fp6 {
        let b_b = Fp2::mul(circuit, &a.c1, b1);
        let t1 = {
            let tmp = Fp2::add(circuit, &a.c1, &a.c2);
            let t = Fp2::mul(circuit, b1, &tmp);
            let t = Fp2::sub(circuit, &t, &b_b);
            Fp2::mul_by_nonresidue(circuit, &t)
        };
        let t2 = {
            let tmp = Fp2::add(circuit, &a.c0, &a.c1);
            let t = Fp2::mul(circuit, b1, &tmp);
            Fp2::sub(circuit, &t, &b_b)
        };
        Fp6 {
            c0: t1,
            c1: t2,
            c2: b_b,
        }
    }

    /// `a^-1`, mapping zero to zero.
    #[component]
    pub fn inverse<C: CircuitContext>(circuit: &mut C, a: &Fp6) -> Fp6 {
        let t0 = Fp2::square(circuit, &a.c0);
        let t1 = Fp2::square(circuit, &a.c1);
        let t2 = Fp2::square(circuit, &a.c2);
        let t3 = Fp2::mul(circuit, &a.c0, &a.c1);
        let t4 = Fp2::mul(circuit, &a.c0, &a.c2);
        let t5 = Fp2::mul(circuit, &a.c1, &a.c2);
        let n5 = Fp2::mul_by_nonresidue(circuit, &t5);

        let s0 = Fp2::sub(circuit, &t0, &n5);
        let t2_nr = Fp2::mul_by_nonresidue(circuit, &t2);
        let s1 = Fp2::sub(circuit, &t2_nr, &t3);
        let s2 = Fp2::sub(circuit, &t1, &t4);

        let a1 = Fp2::mul(circuit, &a.c2, &s1);
        let a2 = Fp2::mul(circuit, &a.c1, &s2);
        let a3 = Fp2::add(circuit, &a1, &a2);
        let a3 = Fp2::mul_by_nonresidue(circuit, &a3);
        let n = Fp2::mul(circuit, &a.c0, &s0);
        let n = Fp2::add(circuit, &n, &a3);
        let t6 = Fp2::inverse(circuit, &n);

        Fp6 {
            c0: Fp2::mul(circuit, &t6, &s0),
            c1: Fp2::mul(circuit, &t6, &s1),
            c2: Fp2::mul(circuit, &t6, &s2),
        }
    }

    pub fn frobenius<C: CircuitContext>(circuit: &mut C, a: &Self, power: usize) -> Self {
        type Cfg = ark_bls12_381::Fq6Config;
        let c0 = Fp2::frobenius(circuit, &a.c0, power);
        let c1 = Fp2::frobenius(circuit, &a.c1, power);
        let c2 = Fp2::frobenius(circuit, &a.c2, power);
        Self {
            c0,
            c1: Fp2::mul_by_constant(circuit, &c1, &Cfg::FROBENIUS_COEFF_FP6_C1[power % 6]),
            c2: Fp2::mul_by_constant(circuit, &c2, &Cfg::FROBENIUS_COEFF_FP6_C2[power % 6]),
        }
    }

    pub fn is_zero<C: CircuitContext>(circuit: &mut C, a: &Self) -> WireId {
        let z = [
            Fp2::is_zero(circuit, &a.c0),
            Fp2::is_zero(circuit, &a.c1),
            Fp2::is_zero(circuit, &a.c2),
        ];
        and_all(circuit, z)
    }

    pub fn equal_constant<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp6) -> WireId {
        let e = [
            Fp2::equal_constant(circuit, &a.c0, &b.c0),
            Fp2::equal_constant(circuit, &a.c1, &b.c1),
            Fp2::equal_constant(circuit, &a.c2, &b.c2),
        ];
        and_all(circuit, e)
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::{Field, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::test_utils::{
        flatten_fp2, flatten_fp6, run_fp_circuit, unflatten_fp6, wires_fp2, wires_fp6,
    };

    #[test]
    fn test_fp6_ops() {
        let mut rng = ChaCha20Rng::seed_from_u64(21);
        let mut xs: Vec<ArkFp6> = (0..2).map(|_| ArkFp6::rand(&mut rng)).collect();
        xs.push(ArkFp6::ZERO);
        let b0 = ArkFp2::rand(&mut rng);
        let b1 = ArkFp2::rand(&mut rng);
        for a in &xs {
            for b in &xs {
                let mut inputs = flatten_fp6(&[*a, *b]);
                inputs.extend(flatten_fp2(&[b0, b1]));
                let out = run_fp_circuit(&inputs, |c, w| {
                    let x = wires_fp6(&w[..12]);
                    let y = wires_fp2(&w[12..]);
                    [
                        Fp6::add(c, &x[0], &x[1]),
                        Fp6::sub(c, &x[0], &x[1]),
                        Fp6::mul(c, &x[0], &x[1]),
                        Fp6::square(c, &x[0]),
                        Fp6::mul_by_01(c, &x[0], &y[0], &y[1]),
                        Fp6::mul_by_1(c, &x[0], &y[1]),
                        Fp6::mul_by_nonresidue(c, &x[0]),
                        Fp6::inverse(c, &x[0]),
                        Fp6::frobenius(c, &x[0], 1),
                        Fp6::frobenius(c, &x[0], 2),
                        Fp6::frobenius(c, &x[0], 3),
                    ]
                    .into_iter()
                    .flat_map(|e| crate::gadgets::bls12_381::test_utils::fp6_limbs(&e))
                    .collect()
                });
                let mut m01 = *a;
                m01.mul_by_01(&b0, &b1);
                let mut m1 = *a;
                m1.mul_by_1(&b1);
                let nr = *a * ArkFp6::new(ArkFp2::ZERO, ArkFp2::ONE, ArkFp2::ZERO);
                let frob = |p: usize| {
                    let mut f = *a;
                    f.frobenius_map_in_place(p);
                    f
                };
                assert_eq!(
                    unflatten_fp6(&out),
                    vec![
                        *a + b,
                        *a - b,
                        *a * b,
                        a.square(),
                        m01,
                        m1,
                        nr,
                        a.inverse().unwrap_or(ArkFp6::ZERO),
                        frob(1),
                        frob(2),
                        frob(3),
                    ]
                );
            }
        }
    }
}

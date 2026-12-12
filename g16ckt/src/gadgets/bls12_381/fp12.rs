//! Fp12 = Fp6[w] / (w^2 - v).

use ark_ff::{Field, Fp12Config};
use circuit_component_macro::component;

use super::{
    fp2::{Fp2, and},
    fp6::Fp6,
};
use crate::{
    CircuitContext, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
};

pub type ArkFp12 = ark_bls12_381::Fq12;

#[derive(Clone, Debug)]
pub struct Fp12 {
    pub c0: Fp6,
    pub c1: Fp6,
}

impl WiresObject for Fp12 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [self.c0.to_wires_vec(), self.c1.to_wires_vec()].concat()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            c0: self.c0.clone_from(wire_gen),
            c1: self.c1.clone_from(wire_gen),
        }
    }
}

impl FromWires for Fp12 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let n = Fp6::ARITY;
        (wires.len() >= Self::ARITY).then(|| Self {
            c0: Fp6::from_wires(&wires[..n]).unwrap(),
            c1: Fp6::from_wires(&wires[n..2 * n]).unwrap(),
        })
    }
}

impl WiresArity for Fp12 {
    const ARITY: usize = 2 * Fp6::ARITY;
}

/// `|x|` for the BLS12-381 parameter `x = -0xd201000000010000`.
pub const X_ABS: u64 = 0xd201_0000_0001_0000;

impl Fp12 {
    pub fn new(mut issue: impl FnMut() -> WireId) -> Self {
        Self {
            c0: Fp6::new(&mut issue),
            c1: Fp6::new(&mut issue),
        }
    }

    pub fn constant(a: &ArkFp12) -> Self {
        Self {
            c0: Fp6::constant(&a.c0),
            c1: Fp6::constant(&a.c1),
        }
    }

    pub fn one() -> Self {
        Self::constant(&ArkFp12::ONE)
    }

    pub fn add<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self {
            c0: Fp6::add(circuit, &a.c0, &b.c0),
            c1: Fp6::add(circuit, &a.c1, &b.c1),
        }
    }

    pub fn sub<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self {
            c0: Fp6::sub(circuit, &a.c0, &b.c0),
            c1: Fp6::sub(circuit, &a.c1, &b.c1),
        }
    }

    /// `a^(p^6)`, the inverse for elements of the cyclotomic subgroup.
    pub fn conjugate<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: a.c0.clone(),
            c1: Fp6::neg(circuit, &a.c1),
        }
    }

    #[component]
    pub fn mul<C: CircuitContext>(circuit: &mut C, a: &Fp12, b: &Fp12) -> Fp12 {
        let aa = Fp6::mul(circuit, &a.c0, &b.c0);
        let bb = Fp6::mul(circuit, &a.c1, &b.c1);
        let sa = Fp6::add(circuit, &a.c0, &a.c1);
        let sb = Fp6::add(circuit, &b.c0, &b.c1);
        let cross = Fp6::mul(circuit, &sa, &sb);
        let cross = Fp6::sub(circuit, &cross, &aa);
        let c1 = Fp6::sub(circuit, &cross, &bb);
        let bb_nr = Fp6::mul_by_nonresidue(circuit, &bb);
        Fp12 {
            c0: Fp6::add(circuit, &aa, &bb_nr),
            c1,
        }
    }

    /// Complex squaring: two Fp6 products.
    #[component]
    pub fn square<C: CircuitContext>(circuit: &mut C, a: &Fp12) -> Fp12 {
        let v0 = Fp6::sub(circuit, &a.c0, &a.c1);
        let c1_nr = Fp6::mul_by_nonresidue(circuit, &a.c1);
        let v3 = Fp6::sub(circuit, &a.c0, &c1_nr);
        let v2 = Fp6::mul(circuit, &a.c0, &a.c1);
        let v0 = Fp6::mul(circuit, &v0, &v3);
        let v2_nr = Fp6::mul_by_nonresidue(circuit, &v2);
        let c0 = Fp6::add(circuit, &v0, &v2);
        Fp12 {
            c0: Fp6::add(circuit, &c0, &v2_nr),
            c1: Fp6::double(circuit, &v2),
        }
    }

    /// Granger-Scott squaring, valid only in the cyclotomic subgroup.
    #[component]
    pub fn cyclotomic_square<C: CircuitContext>(circuit: &mut C, a: &Fp12) -> Fp12 {
        let (r0, r4, r3) = (&a.c0.c0, &a.c0.c1, &a.c0.c2);
        let (r2, r1, r5) = (&a.c1.c0, &a.c1.c1, &a.c1.c2);

        // (x + y w)^2 in Fp4 = Fp2[w]/(w^2 - xi)
        let fp4_square = |circuit: &mut C, x: &Fp2, y: &Fp2| -> (Fp2, Fp2) {
            let tmp = Fp2::mul(circuit, x, y);
            let s = Fp2::add(circuit, x, y);
            let y_nr = Fp2::mul_by_nonresidue(circuit, y);
            let r = Fp2::add(circuit, &y_nr, x);
            let t = Fp2::mul(circuit, &s, &r);
            let t = Fp2::sub(circuit, &t, &tmp);
            let tmp_nr = Fp2::mul_by_nonresidue(circuit, &tmp);
            (Fp2::sub(circuit, &t, &tmp_nr), Fp2::double(circuit, &tmp))
        };
        let (t0, t1) = fp4_square(circuit, r0, r1);
        let (t2, t3) = fp4_square(circuit, r2, r3);
        let (t4, t5) = fp4_square(circuit, r4, r5);

        // 3 t - 2 z
        let minus = |circuit: &mut C, t: &Fp2, z: &Fp2| {
            let d = Fp2::sub(circuit, t, z);
            let d = Fp2::double(circuit, &d);
            Fp2::add(circuit, &d, t)
        };
        // 3 t + 2 z
        let plus = |circuit: &mut C, t: &Fp2, z: &Fp2| {
            let d = Fp2::add(circuit, t, z);
            let d = Fp2::double(circuit, &d);
            Fp2::add(circuit, &d, t)
        };

        let z0 = minus(circuit, &t0, r0);
        let z1 = plus(circuit, &t1, r1);
        let t5_nr = Fp2::mul_by_nonresidue(circuit, &t5);
        let z2 = plus(circuit, &t5_nr, r2);
        let z3 = minus(circuit, &t4, r3);
        let z4 = minus(circuit, &t2, r4);
        let z5 = plus(circuit, &t3, r5);

        Fp12 {
            c0: Fp6 {
                c0: z0,
                c1: z4,
                c2: z3,
            },
            c1: Fp6 {
                c0: z2,
                c1: z1,
                c2: z5,
            },
        }
    }

    /// `a * (b0 + b1 v + b4 v w)`, the shape of an M-type line evaluation.
    #[component]
    pub fn mul_by_014<C: CircuitContext>(
        circuit: &mut C,
        a: &Fp12,
        b0: &Fp2,
        b1: &Fp2,
        b4: &Fp2,
    ) -> Fp12 {
        let aa = Fp6::mul_by_01(circuit, &a.c0, b0, b1);
        let bb = Fp6::mul_by_1(circuit, &a.c1, b4);
        let o = Fp2::add(circuit, b1, b4);
        let s = Fp6::add(circuit, &a.c1, &a.c0);
        let c1 = Fp6::mul_by_01(circuit, &s, b0, &o);
        let c1 = Fp6::sub(circuit, &c1, &aa);
        let c1 = Fp6::sub(circuit, &c1, &bb);
        let bb_nr = Fp6::mul_by_nonresidue(circuit, &bb);
        Fp12 {
            c0: Fp6::add(circuit, &bb_nr, &aa),
            c1,
        }
    }

    /// `a^-1`, mapping zero to zero.
    #[component]
    pub fn inverse<C: CircuitContext>(circuit: &mut C, a: &Fp12) -> Fp12 {
        let t0 = Fp6::square(circuit, &a.c0);
        let t1 = Fp6::square(circuit, &a.c1);
        let t1_nr = Fp6::mul_by_nonresidue(circuit, &t1);
        let norm = Fp6::sub(circuit, &t0, &t1_nr);
        let inv = Fp6::inverse(circuit, &norm);
        let c0 = Fp6::mul(circuit, &a.c0, &inv);
        let c1 = Fp6::mul(circuit, &a.c1, &inv);
        Fp12 {
            c0,
            c1: Fp6::neg(circuit, &c1),
        }
    }

    pub fn frobenius<C: CircuitContext>(circuit: &mut C, a: &Self, power: usize) -> Self {
        let coeff = <ark_bls12_381::Fq12Config as Fp12Config>::FROBENIUS_COEFF_FP12_C1[power % 12];
        let c0 = Fp6::frobenius(circuit, &a.c0, power);
        let c1 = Fp6::frobenius(circuit, &a.c1, power);
        Self {
            c0,
            c1: Fp6::mul_by_constant_fp2(circuit, &c1, &coeff),
        }
    }

    /// `a^|x|` for `a` in the cyclotomic subgroup.
    pub fn cyclotomic_exp_by_x_abs<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        let mut acc = a.clone();
        for i in (0..63).rev() {
            acc = Self::cyclotomic_square(circuit, &acc);
            if (X_ABS >> i) & 1 == 1 {
                acc = Self::mul(circuit, &acc, a);
            }
        }
        acc
    }

    /// `a^x` with the negative BLS parameter, for `a` in the cyclotomic subgroup.
    pub fn exp_by_x<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        let r = Self::cyclotomic_exp_by_x_abs(circuit, a);
        Self::conjugate(circuit, &r)
    }

    pub fn is_zero<C: CircuitContext>(circuit: &mut C, a: &Self) -> WireId {
        let z0 = Fp6::is_zero(circuit, &a.c0);
        let z1 = Fp6::is_zero(circuit, &a.c1);
        and(circuit, z0, z1)
    }

    pub fn equal_constant<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp12) -> WireId {
        let e0 = Fp6::equal_constant(circuit, &a.c0, &b.c0);
        let e1 = Fp6::equal_constant(circuit, &a.c1, &b.c1);
        and(circuit, e0, e1)
    }
}

#[cfg(test)]
mod tests {
    use ark_ec::{AffineRepr, pairing::Pairing};
    use ark_ff::{CyclotomicMultSubgroup, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::{
        fp2::ArkFp2,
        test_utils::{
            flatten_fp2, flatten_fp12, fp12_limbs, run_fp_circuit, unflatten_fp12, wires_fp2,
            wires_fp12,
        },
    };

    #[test]
    fn test_fp12_ops() {
        let mut rng = ChaCha20Rng::seed_from_u64(31);
        let a = ArkFp12::rand(&mut rng);
        let b = ArkFp12::rand(&mut rng);
        let (b0, b1, b4) = (
            ArkFp2::rand(&mut rng),
            ArkFp2::rand(&mut rng),
            ArkFp2::rand(&mut rng),
        );
        let mut inputs = flatten_fp12(&[a, b]);
        inputs.extend(flatten_fp2(&[b0, b1, b4]));
        let out = run_fp_circuit(&inputs, |c, w| {
            let x = wires_fp12(&w[..24]);
            let y = wires_fp2(&w[24..]);
            [
                Fp12::mul(c, &x[0], &x[1]),
                Fp12::square(c, &x[0]),
                Fp12::mul_by_014(c, &x[0], &y[0], &y[1], &y[2]),
                Fp12::inverse(c, &x[0]),
                Fp12::conjugate(c, &x[0]),
                Fp12::frobenius(c, &x[0], 1),
                Fp12::frobenius(c, &x[0], 2),
                Fp12::frobenius(c, &x[0], 3),
            ]
            .into_iter()
            .flat_map(|e| fp12_limbs(&e))
            .collect()
        });
        let mut m014 = a;
        m014.mul_by_014(&b0, &b1, &b4);
        let mut conj = a;
        conj.conjugate_in_place();
        let frob = |p: usize| {
            let mut f = a;
            f.frobenius_map_in_place(p);
            f
        };
        assert_eq!(
            unflatten_fp12(&out),
            vec![
                a * b,
                a.square(),
                m014,
                a.inverse().unwrap(),
                conj,
                frob(1),
                frob(2),
                frob(3),
            ]
        );
    }

    #[test]
    fn test_fp12_cyclotomic() {
        // A pairing output lies in the cyclotomic subgroup.
        let g = ark_bls12_381::Bls12_381::pairing(
            ark_bls12_381::G1Affine::generator(),
            ark_bls12_381::G2Affine::generator(),
        )
        .0;
        let out = run_fp_circuit(&flatten_fp12(&[g]), |c, w| {
            let x = wires_fp12(w);
            [Fp12::cyclotomic_square(c, &x[0]), Fp12::exp_by_x(c, &x[0])]
                .into_iter()
                .flat_map(|e| fp12_limbs(&e))
                .collect()
        });
        let mut exp = g.cyclotomic_exp([X_ABS]);
        exp.cyclotomic_inverse_in_place();
        assert_eq!(unflatten_fp12(&out), vec![g.cyclotomic_square(), exp]);
    }
}

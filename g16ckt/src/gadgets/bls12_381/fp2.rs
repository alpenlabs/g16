//! Fp2 = Fp[u] / (u^2 + 1).

use ark_ff::{AdditiveGroup, Field, Fp2Config};
use circuit_component_macro::component;
use num_bigint::BigUint;
use num_traits::Zero;

use super::fp::{self, ArkFp};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    gadgets::bigint::BigIntWires,
};

pub type ArkFp2 = ark_bls12_381::Fq2;

#[derive(Clone, Debug)]
pub struct Fp2 {
    pub c0: BigIntWires,
    pub c1: BigIntWires,
}

impl WiresObject for Fp2 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.c0.iter().chain(self.c1.iter()).copied().collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            c0: self.c0.clone_from(wire_gen),
            c1: self.c1.clone_from(wire_gen),
        }
    }
}

impl FromWires for Fp2 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        (wires.len() >= Self::ARITY).then(|| Self {
            c0: BigIntWires::from_bits(wires[..fp::N_BITS].iter().copied()),
            c1: BigIntWires::from_bits(wires[fp::N_BITS..Self::ARITY].iter().copied()),
        })
    }
}

impl WiresArity for Fp2 {
    const ARITY: usize = 2 * fp::N_BITS;
}

impl Fp2 {
    pub fn new(mut issue: impl FnMut() -> WireId) -> Self {
        Self {
            c0: fp::new(&mut issue),
            c1: fp::new(&mut issue),
        }
    }

    pub fn constant(a: &ArkFp2) -> Self {
        Self {
            c0: fp::constant(&a.c0),
            c1: fp::constant(&a.c1),
        }
    }

    pub fn zero() -> Self {
        Self::constant(&ArkFp2::ZERO)
    }

    pub fn one() -> Self {
        Self::constant(&ArkFp2::ONE)
    }

    pub fn add<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self {
            c0: fp::add(circuit, &a.c0, &b.c0),
            c1: fp::add(circuit, &a.c1, &b.c1),
        }
    }

    pub fn add_constant<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp2) -> Self {
        Self {
            c0: fp::add_constant(circuit, &a.c0, &b.c0),
            c1: fp::add_constant(circuit, &a.c1, &b.c1),
        }
    }

    pub fn sub<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> Self {
        Self {
            c0: fp::sub(circuit, &a.c0, &b.c0),
            c1: fp::sub(circuit, &a.c1, &b.c1),
        }
    }

    pub fn neg<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: fp::neg(circuit, &a.c0),
            c1: fp::neg(circuit, &a.c1),
        }
    }

    pub fn double<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: fp::double(circuit, &a.c0),
            c1: fp::double(circuit, &a.c1),
        }
    }

    pub fn triple<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: fp::triple(circuit, &a.c0),
            c1: fp::triple(circuit, &a.c1),
        }
    }

    pub fn conjugate<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: a.c0.clone(),
            c1: fp::neg(circuit, &a.c1),
        }
    }

    /// Karatsuba: three Fp products.
    #[component]
    pub fn mul<C: CircuitContext>(circuit: &mut C, a: &Fp2, b: &Fp2) -> Fp2 {
        let v0 = fp::mul(circuit, &a.c0, &b.c0);
        let v1 = fp::mul(circuit, &a.c1, &b.c1);
        let sa = fp::add(circuit, &a.c0, &a.c1);
        let sb = fp::add(circuit, &b.c0, &b.c1);
        let cross = fp::mul(circuit, &sa, &sb);
        let cross = fp::sub(circuit, &cross, &v0);
        Fp2 {
            c0: fp::sub(circuit, &v0, &v1),
            c1: fp::sub(circuit, &cross, &v1),
        }
    }

    /// `(c0 + c1)(c0 - c1) + 2 c0 c1 u`
    #[component]
    pub fn square<C: CircuitContext>(circuit: &mut C, a: &Fp2) -> Fp2 {
        let s = fp::add(circuit, &a.c0, &a.c1);
        let d = fp::sub(circuit, &a.c0, &a.c1);
        let c0 = fp::mul(circuit, &s, &d);
        let p = fp::mul(circuit, &a.c0, &a.c1);
        Fp2 {
            c0,
            c1: fp::double(circuit, &p),
        }
    }

    #[component]
    pub fn mul_by_fp<C: CircuitContext>(circuit: &mut C, a: &Fp2, b: &BigIntWires) -> Fp2 {
        Fp2 {
            c0: fp::mul(circuit, &a.c0, b),
            c1: fp::mul(circuit, &a.c1, b),
        }
    }

    #[component(offcircuit_args = "b")]
    pub fn mul_by_constant<C: CircuitContext>(circuit: &mut C, a: &Fp2, b: &ArkFp2) -> Fp2 {
        if b.c1.is_zero() {
            return Fp2 {
                c0: fp::mul_by_constant(circuit, &a.c0, &b.c0),
                c1: fp::mul_by_constant(circuit, &a.c1, &b.c0),
            };
        }
        if b.c0.is_zero() {
            // (a0 + a1 u) * b1 u = -a1 b1 + a0 b1 u
            let t = fp::mul_by_constant(circuit, &a.c1, &b.c1);
            return Fp2 {
                c0: fp::neg(circuit, &t),
                c1: fp::mul_by_constant(circuit, &a.c0, &b.c1),
            };
        }
        let a0b0 = fp::mul_by_constant(circuit, &a.c0, &b.c0);
        let a1b1 = fp::mul_by_constant(circuit, &a.c1, &b.c1);
        let a0b1 = fp::mul_by_constant(circuit, &a.c0, &b.c1);
        let a1b0 = fp::mul_by_constant(circuit, &a.c1, &b.c0);
        Fp2 {
            c0: fp::sub(circuit, &a0b0, &a1b1),
            c1: fp::add(circuit, &a0b1, &a1b0),
        }
    }

    pub fn mul_by_constant_fp<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp) -> Self {
        Self {
            c0: fp::mul_by_constant(circuit, &a.c0, b),
            c1: fp::mul_by_constant(circuit, &a.c1, b),
        }
    }

    /// Multiply by the Fp6 non-residue `1 + u`: `(c0 - c1) + (c0 + c1) u`.
    pub fn mul_by_nonresidue<C: CircuitContext>(circuit: &mut C, a: &Self) -> Self {
        Self {
            c0: fp::sub(circuit, &a.c0, &a.c1),
            c1: fp::add(circuit, &a.c0, &a.c1),
        }
    }

    /// `a^-1`, mapping zero to zero.
    #[component]
    pub fn inverse<C: CircuitContext>(circuit: &mut C, a: &Fp2) -> Fp2 {
        let t0 = fp::square(circuit, &a.c0);
        let t1 = fp::square(circuit, &a.c1);
        let norm = fp::add(circuit, &t0, &t1);
        let inv = fp::inverse(circuit, &norm);
        let c0 = fp::mul(circuit, &a.c0, &inv);
        let c1 = fp::mul(circuit, &a.c1, &inv);
        Fp2 {
            c0,
            c1: fp::neg(circuit, &c1),
        }
    }

    pub fn frobenius<C: CircuitContext>(circuit: &mut C, a: &Self, power: usize) -> Self {
        let coeff = <ark_bls12_381::Fq2Config as Fp2Config>::FROBENIUS_COEFF_FP2_C1[power % 2];
        Self {
            c0: a.c0.clone(),
            c1: fp::mul_by_constant(circuit, &a.c1, &coeff),
        }
    }

    pub fn is_zero<C: CircuitContext>(circuit: &mut C, a: &Self) -> WireId {
        let z0 = fp::is_zero(circuit, &a.c0);
        let z1 = fp::is_zero(circuit, &a.c1);
        and(circuit, z0, z1)
    }

    pub fn equal<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self) -> WireId {
        let e0 = fp::equal(circuit, &a.c0, &b.c0);
        let e1 = fp::equal(circuit, &a.c1, &b.c1);
        and(circuit, e0, e1)
    }

    pub fn equal_constant<C: CircuitContext>(circuit: &mut C, a: &Self, b: &ArkFp2) -> WireId {
        let e0 = fp::equal_constant(circuit, &a.c0, &b.c0);
        let e1 = fp::equal_constant(circuit, &a.c1, &b.c1);
        and(circuit, e0, e1)
    }

    /// `s ? a : b`
    pub fn select<C: CircuitContext>(circuit: &mut C, a: &Self, b: &Self, s: WireId) -> Self {
        Self {
            c0: fp::select(circuit, &a.c0, &b.c0, s),
            c1: fp::select(circuit, &a.c1, &b.c1, s),
        }
    }

    /// `a^e` for a constant exponent, by left-to-right square and multiply.
    pub fn pow_by_constant<C: CircuitContext>(
        circuit: &mut C,
        a: &Self,
        exponent: &BigUint,
    ) -> Self {
        if exponent.is_zero() {
            return Self::one();
        }
        let mut acc = a.clone();
        for i in (0..exponent.bits() - 1).rev() {
            acc = Self::square(circuit, &acc);
            if exponent.bit(i) {
                acc = Self::mul(circuit, &acc, a);
            }
        }
        acc
    }

    /// Square root for `p = 3 mod 4` (eprint 2012/685, algorithm 9) and whether `a` is a
    /// square; the root is correct whenever the flag is set.
    pub fn sqrt<C: CircuitContext>(circuit: &mut C, a: &Self) -> (Self, WireId) {
        let p = fp::modulus();
        let a1 = Self::pow_by_constant(circuit, a, &((p - 3u32) >> 2));
        let x0 = Self::mul(circuit, &a1, a);
        let alpha = Self::mul(circuit, &a1, &x0);

        // alpha = -1: the root is u * x0
        let alpha_is_minus_one = Self::equal_constant(circuit, &alpha, &-ArkFp2::ONE);
        let u_x0 = Self {
            c0: fp::neg(circuit, &x0.c1),
            c1: x0.c0.clone(),
        };
        // otherwise: (1 + alpha)^((p - 1) / 2) * x0
        let one_plus_alpha = Self::add_constant(circuit, &alpha, &ArkFp2::ONE);
        let b = Self::pow_by_constant(circuit, &one_plus_alpha, &((p - 1u32) >> 1));
        let b_x0 = Self::mul(circuit, &b, &x0);

        let root = Self::select(circuit, &u_x0, &b_x0, alpha_is_minus_one);
        let root_squared = Self::square(circuit, &root);
        let is_square = Self::equal(circuit, &root_squared, a);
        (root, is_square)
    }

    /// Whether `a > -a` in the order that compares `c1` first, then `c0`.
    pub fn is_lexicographically_largest<C: CircuitContext>(circuit: &mut C, a: &Self) -> WireId {
        let c1_is_zero = fp::is_zero(circuit, &a.c1);
        let c0_largest = fp::is_lexicographically_largest(circuit, &a.c0);
        let c1_largest = fp::is_lexicographically_largest(circuit, &a.c1);
        select_bit(circuit, c0_largest, c1_largest, c1_is_zero)
    }
}

/// `s ? a : b` on single wires.
pub fn select_bit<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId, s: WireId) -> WireId {
    let diff = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a, b, diff));
    let masked = and(circuit, s, diff);
    let out = circuit.issue_wire();
    circuit.add_gate(Gate::xor(b, masked, out));
    out
}

pub fn and<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId) -> WireId {
    let w = circuit.issue_wire();
    circuit.add_gate(Gate::and(a, b, w));
    w
}

pub fn and_all<C: CircuitContext>(
    circuit: &mut C,
    wires: impl IntoIterator<Item = WireId>,
) -> WireId {
    wires
        .into_iter()
        .reduce(|acc, w| and(circuit, acc, w))
        .unwrap_or(crate::circuit::TRUE_WIRE)
}

pub fn not<C: CircuitContext>(circuit: &mut C, a: WireId) -> WireId {
    let w = circuit.issue_wire();
    circuit.add_gate(Gate::not(a, w));
    w
}

#[cfg(test)]
mod tests {
    use ark_ff::UniformRand;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::test_utils::{
        flatten_fp2, run_fp_circuit, unflatten_fp2, wires_fp2,
    };

    #[test]
    fn test_fp2_ops() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let mut xs: Vec<ArkFp2> = (0..3).map(|_| ArkFp2::rand(&mut rng)).collect();
        xs.push(ArkFp2::ZERO);
        let k = ArkFp2::rand(&mut rng);
        let kp = ArkFp::rand(&mut rng);
        for a in &xs {
            for b in &xs {
                let out = run_fp_circuit(&flatten_fp2(&[*a, *b]), |c, w| {
                    let w = wires_fp2(w);
                    [
                        Fp2::add(c, &w[0], &w[1]),
                        Fp2::sub(c, &w[0], &w[1]),
                        Fp2::neg(c, &w[0]),
                        Fp2::mul(c, &w[0], &w[1]),
                        Fp2::square(c, &w[0]),
                        Fp2::mul_by_fp(c, &w[0], &w[1].c0),
                        Fp2::mul_by_constant(c, &w[0], &k),
                        Fp2::mul_by_constant_fp(c, &w[0], &kp),
                        Fp2::mul_by_nonresidue(c, &w[0]),
                        Fp2::inverse(c, &w[0]),
                        Fp2::frobenius(c, &w[0], 1),
                        Fp2::conjugate(c, &w[1]),
                    ]
                    .into_iter()
                    .flat_map(|e| [e.c0, e.c1])
                    .collect()
                });
                let mut b0 = *a;
                b0.mul_assign_by_fp(&b.c0);
                let mut kpa = *a;
                kpa.mul_assign_by_fp(&kp);
                let mut frob = *a;
                frob.frobenius_map_in_place(1);
                let mut conj = *b;
                conj.conjugate_in_place();
                assert_eq!(
                    unflatten_fp2(&out),
                    vec![
                        *a + b,
                        *a - b,
                        -*a,
                        *a * b,
                        a.square(),
                        b0,
                        *a * k,
                        kpa,
                        *a * ArkFp2::new(ArkFp::ONE, ArkFp::ONE),
                        a.inverse().unwrap_or(ArkFp2::ZERO),
                        frob,
                        conj,
                    ]
                );
            }
        }
    }
}

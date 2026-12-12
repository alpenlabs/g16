//! Groth16 verifier over BLS12-381.
//!
//! Checks `e(A, B) * e(vk_x, -gamma) * e(C, -delta) == e(alpha, beta)` with
//! `vk_x = gamma_abc[0] + sum_i public[i] * gamma_abc[i + 1]`, the same equation and
//! pairing order as `ark_groth16::Groth16::verify_proof`. The verifying key is a
//! circuit constant; the proof and public inputs are wires.
//!
//! Proof coordinates enter as raw standard-form integers (not Montgomery) so the
//! circuit itself enforces canonical encoding, curve membership and subgroup
//! membership of `A`, `B` and `C`.

use ark_bls12_381::Bls12_381;
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_groth16::{Proof, VerifyingKey};

use super::{
    fp::{self, ArkFp},
    fp2::and_all,
    fp12::Fp12,
    g1::{self, ArkFr, FR_BITS, G1},
    g2::{self, G2},
    pairing::{G2Arg, final_exponentiation, multi_miller_loop},
};
use crate::{
    CircuitContext, WireId,
    circuit::{CircuitInput, CircuitMode, EncodeInput},
    gadgets::bigint::{BigIntWires, BigUint, bits_from_biguint_with_len},
};

#[derive(Clone, Debug)]
pub struct Groth16Bls12Input {
    pub public: Vec<ArkFr>,
    pub proof: Proof<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

#[derive(Clone, Debug)]
pub struct Groth16Bls12InputWires {
    /// Little-endian scalar bits, `FR_BITS` each.
    pub public: Vec<BigIntWires>,
    /// `(x, y)` of A.
    pub a: [BigIntWires; 2],
    /// `(x.c0, x.c1, y.c0, y.c1)` of B.
    pub b: [BigIntWires; 4],
    /// `(x, y)` of C.
    pub c: [BigIntWires; 2],
    pub vk: VerifyingKey<Bls12_381>,
}

fn g1_coords(p: &ark_bls12_381::G1Affine) -> [ArkFp; 2] {
    // the identity is encoded as (0, 0), which is off the curve
    p.xy().map_or([ArkFp::default(); 2], |(x, y)| [x, y])
}

fn g2_coords(p: &ark_bls12_381::G2Affine) -> [ArkFp; 4] {
    p.xy()
        .map_or([ArkFp::default(); 4], |(x, y)| [x.c0, x.c1, y.c0, y.c1])
}

impl Groth16Bls12Input {
    /// `(value, bit width)` of every input wire group, in allocation order.
    fn raw_values(&self) -> Vec<(BigUint, usize)> {
        let fr = |s: &ArkFr| {
            use ark_ff::{BigInteger, PrimeField};
            (
                BigUint::from_bytes_le(&s.into_bigint().to_bytes_le()),
                FR_BITS,
            )
        };
        let fq = |x: &ArkFp| (fp::to_biguint(x), fp::N_BITS);
        self.public
            .iter()
            .map(fr)
            .chain(g1_coords(&self.proof.a).iter().map(fq))
            .chain(g2_coords(&self.proof.b).iter().map(fq))
            .chain(g1_coords(&self.proof.c).iter().map(fq))
            .collect()
    }
}

impl CircuitInput for Groth16Bls12Input {
    type WireRepr = Groth16Bls12InputWires;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        let public = self
            .public
            .iter()
            .map(|_| BigIntWires::new(&mut issue, FR_BITS))
            .collect();
        let mut fq = || fp::new(&mut issue);
        Groth16Bls12InputWires {
            public,
            a: [fq(), fq()],
            b: [fq(), fq(), fq(), fq()],
            c: [fq(), fq()],
            vk: self.vk.clone(),
        }
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.public
            .iter()
            .chain(&repr.a)
            .chain(&repr.b)
            .chain(&repr.c)
            .flat_map(|w| w.bits.iter().copied())
            .collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for Groth16Bls12Input {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        let wires = repr
            .public
            .iter()
            .chain(&repr.a)
            .chain(&repr.b)
            .chain(&repr.c);
        for (wires, (value, len)) in wires.zip(self.raw_values()) {
            let bits = bits_from_biguint_with_len(&value, len).unwrap();
            for (w, b) in wires.bits.iter().zip(bits.iter()) {
                cache.feed_wire(*w, *b);
            }
        }
    }
}

/// `e(alpha, beta)`, the right-hand side of the verification equation.
pub fn alpha_beta(vk: &VerifyingKey<Bls12_381>) -> ark_bls12_381::Fq12 {
    Bls12_381::pairing(vk.alpha_g1, vk.beta_g2).0
}

/// Returns a wire that is 1 iff the proof verifies against `input.vk` and the public inputs.
pub fn groth16_verify<C: CircuitContext>(
    circuit: &mut C,
    input: &Groth16Bls12InputWires,
) -> WireId {
    let (a, a_ok) = g1::from_raw_affine(circuit, &input.a[0], &input.a[1]);
    let (b, b_ok) = g2::from_raw_affine(circuit, &input.b);
    let (c, c_ok) = g1::from_raw_affine(circuit, &input.c[0], &input.c[1]);
    let equation = groth16_verify_points(circuit, &input.public, &a, &b, &c, &input.vk);
    and_all(circuit, [a_ok, b_ok, c_ok, equation])
}

/// The verification equation over already-validated affine subgroup points (`z = 1`),
/// together with canonicity of the public scalars.
pub fn groth16_verify_points<C: CircuitContext>(
    circuit: &mut C,
    public: &[BigIntWires],
    a: &G1,
    b: &G2,
    c: &G1,
    vk: &VerifyingKey<Bls12_381>,
) -> WireId {
    assert_eq!(
        vk.gamma_abc_g1.len(),
        public.len() + 1,
        "verifying key does not match the number of public inputs"
    );
    assert!(
        !vk.gamma_g2.is_zero() && !vk.delta_g2.is_zero(),
        "verifying key gamma and delta must not be the identity"
    );

    let scalars_ok: Vec<WireId> = public
        .iter()
        .map(|s| g1::is_canonical_scalar(circuit, s))
        .collect();

    let bases: Vec<_> = vk.gamma_abc_g1[1..]
        .iter()
        .map(|p| p.into_group())
        .collect();
    let vk_x =
        g1::msm_with_constant_bases(circuit, &vk.gamma_abc_g1[0].into_group(), public, &bases);
    let (vk_x_x, vk_x_y, vk_x_ok) = G1::to_affine(circuit, &vk_x);

    let ml = multi_miller_loop(
        circuit,
        &[
            (a.x.clone(), a.y.clone()),
            (vk_x_x, vk_x_y),
            (c.x.clone(), c.y.clone()),
        ],
        vec![
            G2Arg::Wires(b.x.clone(), b.y.clone()),
            G2Arg::Constant((-vk.gamma_g2.into_group()).into_affine()),
            G2Arg::Constant((-vk.delta_g2.into_group()).into_affine()),
        ],
    );
    let (fe, fe_ok) = final_exponentiation(circuit, &ml);
    let equation_holds = Fp12::equal_constant(circuit, &fe, &alpha_beta(vk));

    and_all(
        circuit,
        scalars_ok
            .into_iter()
            .chain([vk_x_ok, fe_ok, equation_holds]),
    )
}

#[cfg(test)]
mod tests;

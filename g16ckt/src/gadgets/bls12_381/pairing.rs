//! BLS12-381 M-twist line preparation and evaluation.

use ark_bls12_381::{Config, Fq2 as NativeFq2, G2Affine};
use ark_ec::bls12::G2Prepared;
use ark_ff::{BigInteger, PrimeField};

use super::{Fq, Fq2, Fq6, Fq12, G1Projective};
use crate::{
    CircuitContext, WireId,
    circuit::{OffCircuitParam, WiresObject},
    component,
};

mod homogeneous;
pub use homogeneous::G2HomProjective;

/// Three native Fq2 coefficients in arkworks order, before Montgomery encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EllCoeff(pub [NativeFq2; 3]);

impl OffCircuitParam for EllCoeff {
    fn to_key_bytes(&self) -> Vec<u8> {
        // Six fixed-width 48-byte integers, c0 then c1 for each Fq2.
        self.0
            .iter()
            .flat_map(|c| [c.c0, c.c1])
            .flat_map(|c| c.into_bigint().to_bytes_le())
            .collect()
    }
}

/// Prepare a trusted finite G2 constant. The 63 doublings and 5 additions
/// occur in arkworks order. An identity has no usable line table.
pub fn ell_coeffs(q: G2Affine) -> Option<[EllCoeff; 68]> {
    let prepared = G2Prepared::<Config>::from(q);
    if prepared.infinity || prepared.ell_coeffs.len() != 68 {
        return None;
    }
    Some(std::array::from_fn(|i| {
        let (c0, c1, c2) = prepared.ell_coeffs[i];
        EllCoeff([c0, c1, c2])
    }))
}

/// Multiply f by an M-type line at a finite affine G1 point (Z = 1).
/// All wires are Montgomery residues. The three Fq6 coefficients represent
/// the line triple, with c1 scaled by P.x and c2 by P.y in slots 1 and 4.
pub fn ell_montgomery(
    circuit: &mut impl CircuitContext,
    f: &Fq12,
    coeffs: &Fq6,
    p: &G1Projective,
) -> Fq12 {
    let [c0, c1, c2] = &coeffs.0;
    let c1 = Fq2(c1
        .0
        .each_ref()
        .map(|c| Fq::mul_montgomery(circuit, c, &p.x)));
    let c4 = Fq2(c2
        .0
        .each_ref()
        .map(|c| Fq::mul_montgomery(circuit, c, &p.y)));
    Fq12::mul_by_014_montgomery(circuit, f, c0, &c1, &c4)
}

// The constant line component has only the accumulator and G1 point as inputs.
impl WiresObject for (Fq12, G1Projective) {
    fn to_wires_vec(&self) -> Vec<WireId> {
        let mut wires = self.0.to_wires_vec();
        wires.extend(self.1.to_wires_vec());
        wires
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        (
            WiresObject::clone_from(&self.0, wire_gen),
            WiresObject::clone_from(&self.1, wire_gen),
        )
    }
}

/// As in [`ell_montgomery`], with a native line from [`ell_coeffs`].
#[component(offcircuit_args = "coeffs")]
pub fn ell_by_constant_montgomery(
    circuit: &mut impl CircuitContext,
    f: &Fq12,
    coeffs: &EllCoeff,
    p: &G1Projective,
) -> Fq12 {
    let [c0, c1, c2] = coeffs.0.map(Fq2::as_montgomery);
    let c1 = Fq2([c1.c0, c1.c1].map(|c| Fq::mul_by_constant_montgomery(circuit, &p.x, &c)));
    let c4 = Fq2([c2.c0, c2.c1].map(|c| Fq::mul_by_constant_montgomery(circuit, &p.y, &c)));
    Fq12::mul_by_014_constant0_montgomery(circuit, f, &c0, &c1, &c4)
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq6 as NativeFq6, Fq12 as NativeFq12, G1Affine};
    use ark_ec::AffineRepr;
    use ark_ff::{AdditiveGroup, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::circuit::{CircuitBuilder, FromWires};

    #[test]
    fn constant_tables_preserve_all_arkworks_lines_and_reject_infinity() {
        assert!(ell_coeffs(G2Affine::zero()).is_none());
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        for q in [-G2Affine::generator(), -G2Affine::rand(&mut rng)] {
            let lines = ell_coeffs(q).unwrap();
            let prepared = G2Prepared::<Config>::from(q);
            assert_eq!(prepared.ell_coeffs.len(), 68);
            for (line, (c0, c1, c2)) in lines.iter().zip(prepared.ell_coeffs) {
                assert_eq!(line.0, [c0, c1, c2]);
            }
        }
    }

    #[test]
    fn line_key_encodes_six_fixed_width_coefficients_in_order() {
        let line = EllCoeff(std::array::from_fn(|i| {
            let a = 256 + 2 * i as u16;
            NativeFq2::new(a.into(), (a + 1).into())
        }));
        let mut expected = [0; 6 * 48];
        for (i, bytes) in expected.chunks_exact_mut(48).enumerate() {
            bytes[..2].copy_from_slice(&(256 + i as u16).to_le_bytes());
        }
        assert_eq!(line.to_key_bytes(), expected);
    }

    fn dense_line(line: EllCoeff, p: G1Affine) -> NativeFq12 {
        let [c0, mut c1, mut c2] = line.0;
        c1.mul_assign_by_fp(&p.x);
        c2.mul_assign_by_fp(&p.y);
        let zero = NativeFq2::ZERO;
        NativeFq12::new(NativeFq6::new(c0, c1, zero), NativeFq6::new(zero, c2, zero))
    }

    #[test]
    fn variable_and_alternating_constant_lines_match_dense_products() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let f = NativeFq12::rand(&mut rng);
        let p = G1Affine::rand(&mut rng);
        // The first two entries are a doubling and an addition.
        let lines = ell_coeffs(-G2Affine::generator()).unwrap();
        let [c0, c1, c2] = lines[0].0;
        let coeff = NativeFq6::new(c0, c1, c2);

        let mut input = [false; Fq12::N_BITS + G1Projective::N_BITS + Fq6::N_BITS];
        let (a, rest) = input.split_at_mut(Fq12::N_BITS);
        let (b, c) = rest.split_at_mut(G1Projective::N_BITS);
        a.copy_from_slice(&Fq12::to_bits(Fq12::as_montgomery(f)));
        b.copy_from_slice(&G1Projective::to_montgomery_bits(&p.into_group()));
        c.copy_from_slice(&Fq6::to_bits(Fq6::as_montgomery(coeff)));

        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                let (a, rest) = wires.split_at(Fq12::N_BITS);
                let (b, c) = rest.split_at(G1Projective::N_BITS);
                let f = Fq12::from_wires(a).unwrap();
                let p = G1Projective::from_wires(b).unwrap();
                let coeff = Fq6::from_wires(c).unwrap();
                let mut output = ell_montgomery(ctx, &f, &coeff, &p).to_wires_vec();
                for index in [0, 1, 0] {
                    let product = ell_by_constant_montgomery(ctx, &f, &lines[index], &p);
                    output.extend(product.to_wires_vec());
                }
                output
            });
        assert_eq!(result.output_value.len(), 4 * Fq12::N_BITS);
        for (raw, i) in result
            .output_value
            .chunks_exact(Fq12::N_BITS)
            .zip([0, 0, 1, 0])
        {
            let expected = f * dense_line(lines[i], p);
            assert_eq!(Fq12::from_bits(raw), Some(Fq12::as_montgomery(expected)));
        }
    }
}

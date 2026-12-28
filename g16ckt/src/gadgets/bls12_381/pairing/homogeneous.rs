use ark_bls12_381::{Fq2 as NativeFq2, g2};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ff::Field;

use crate::{
    CircuitContext,
    gadgets::bls12_381::{Fq2, Fq6, G2Projective},
};

/// Homogeneous G2 accumulator (X/Z, Y/Z) for M-twist line generation.
/// Each update emits the arkworks line triple in Montgomery form.
/// The caller must separately check curve validity and subgroup membership.
pub struct G2HomProjective {
    x: Fq2,
    y: Fq2,
    z: Fq2,
}

// Formulae and coefficient order follow ark_ec 0.5 bls12::G2HomProjective.
impl G2HomProjective {
    /// Start from a finite affine G2 point (Z = 1) in Montgomery form.
    pub fn from_affine(q: &G2Projective) -> Self {
        Self {
            x: q.x.clone(),
            y: q.y.clone(),
            z: Fq2::montgomery_constant(NativeFq2::ONE),
        }
    }

    /// Return the homogeneous coordinates (X, Y, Z) representing (X/Z, Y/Z).
    pub(super) fn coords(&self) -> (&Fq2, &Fq2, &Fq2) {
        (&self.x, &self.y, &self.z)
    }

    /// Double the accumulator and return (i, 3j, −h).
    pub fn double_in_place(&mut self, circuit: &mut impl CircuitContext) -> Fq6 {
        let xy = Fq2::mul_montgomery(circuit, &self.x, &self.y);
        let a = Fq2::half(circuit, &xy);
        let b = Fq2::square_montgomery(circuit, &self.y);
        let c = Fq2::square_montgomery(circuit, &self.z);
        let triple_c = Fq2::triple(circuit, &c);
        // BLS12-381 twist parameter B = 4(1 + u) = 4·ξ.
        debug_assert_eq!(g2::Config::COEFF_B, NativeFq2::new(4u8.into(), 4u8.into()));
        let xi_triple_c = Fq2::mul_by_nonresidue(circuit, &triple_c);
        let twice = Fq2::double(circuit, &xi_triple_c);
        let e = Fq2::double(circuit, &twice);
        let f = Fq2::triple(circuit, &e);
        let sum = Fq2::add(circuit, &b, &f);
        let g = Fq2::half(circuit, &sum);
        let yz = Fq2::add(circuit, &self.y, &self.z);
        let yz_squared = Fq2::square_montgomery(circuit, &yz);
        let bc = Fq2::add(circuit, &b, &c);
        let h = Fq2::sub(circuit, &yz_squared, &bc);
        let i = Fq2::sub(circuit, &e, &b);
        let j = Fq2::square_montgomery(circuit, &self.x);

        let difference = Fq2::sub(circuit, &b, &f);
        let g2 = Fq2::square_montgomery(circuit, &g);
        let e2 = Fq2::square_montgomery(circuit, &e);
        let triple_e2 = Fq2::triple(circuit, &e2);
        self.x = Fq2::mul_montgomery(circuit, &a, &difference);
        self.y = Fq2::sub(circuit, &g2, &triple_e2);
        self.z = Fq2::mul_montgomery(circuit, &b, &h);
        Fq6([i, Fq2::triple(circuit, &j), Fq2::neg(circuit, &h)])
    }

    /// Add a finite affine Q (Z = 1) in Montgomery form and return (j, −θ, λ).
    /// This mixed addition requires distinct, nonopposite points.
    pub fn add_in_place(&mut self, circuit: &mut impl CircuitContext, q: &G2Projective) -> Fq6 {
        let qy_z = Fq2::mul_montgomery(circuit, &q.y, &self.z);
        let qx_z = Fq2::mul_montgomery(circuit, &q.x, &self.z);
        let theta = Fq2::sub(circuit, &self.y, &qy_z);
        let lambda = Fq2::sub(circuit, &self.x, &qx_z);
        let c = Fq2::square_montgomery(circuit, &theta);
        let d = Fq2::square_montgomery(circuit, &lambda);
        let e = Fq2::mul_montgomery(circuit, &lambda, &d);
        let f = Fq2::mul_montgomery(circuit, &self.z, &c);
        let g = Fq2::mul_montgomery(circuit, &self.x, &d);
        let sum = Fq2::add(circuit, &e, &f);
        let twice_g = Fq2::double(circuit, &g);
        let h = Fq2::sub(circuit, &sum, &twice_g);

        let difference = Fq2::sub(circuit, &g, &h);
        let product = Fq2::mul_montgomery(circuit, &theta, &difference);
        let ey = Fq2::mul_montgomery(circuit, &e, &self.y);
        self.x = Fq2::mul_montgomery(circuit, &lambda, &h);
        self.y = Fq2::sub(circuit, &product, &ey);
        self.z = Fq2::mul_montgomery(circuit, &self.z, &e);

        let theta_x = Fq2::mul_montgomery(circuit, &theta, &q.x);
        let lambda_y = Fq2::mul_montgomery(circuit, &lambda, &q.y);
        let j = Fq2::sub(circuit, &theta_x, &lambda_y);
        Fq6([j, Fq2::neg(circuit, &theta), lambda])
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Config, Fq6 as NativeFq6, G2Affine};
    use ark_ec::{
        AffineRepr, CurveGroup,
        bls12::{Bls12Config, G2Prepared},
    };
    use ark_ff::{AdditiveGroup, BitIteratorBE, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::circuit::{CircuitBuilder, FromWires, WiresObject};

    #[test]
    fn homogeneous_updates_match_native_affine_coordinates() {
        let q = G2Affine::generator().into_group();
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            G2Projective::to_montgomery_bits(&q),
            65536,
            |ctx, wires| {
                let q = G2Projective::from_wires(wires).unwrap();
                let mut r = G2HomProjective::from_affine(&q);
                let mut output = Vec::new();
                r.double_in_place(ctx);
                for c in [&r.x, &r.y, &r.z] {
                    output.extend(c.to_wires_vec());
                }
                r.add_in_place(ctx, &q);
                for c in [&r.x, &r.y, &r.z] {
                    output.extend(c.to_wires_vec());
                }
                output
            },
        );
        let doubled = q.double();
        assert_eq!(result.output_value.len(), 6 * Fq2::N_BITS);
        for (raw, expected) in result
            .output_value
            .chunks_exact(3 * Fq2::N_BITS)
            .zip([doubled, doubled + q])
        {
            let [x, y, z] = std::array::from_fn(|i| {
                let bits = &raw[i * Fq2::N_BITS..(i + 1) * Fq2::N_BITS];
                Fq2::from_montgomery(Fq2::from_bits(bits).unwrap())
            });
            let affine = expected.into_affine();
            assert_ne!(z, NativeFq2::ZERO);
            assert_eq!(x, affine.x * z);
            assert_eq!(y, affine.y * z);
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run all 68 variable lines with --release")]
    fn all_variable_lines_match_prepared_coefficients() {
        let q = -G2Affine::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let expected = G2Prepared::<Config>::from(q).ell_coeffs;
        assert_eq!(expected.len(), 68);
        // The test retains all 68 triples for comparison.
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            G2Projective::to_montgomery_bits(&q.into_group()),
            262144,
            |ctx, wires| {
                let q = G2Projective::from_wires(wires).unwrap();
                let mut r = G2HomProjective::from_affine(&q);
                let mut output = Vec::new();
                for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
                    output.extend(r.double_in_place(ctx).to_wires_vec());
                    if bit {
                        output.extend(r.add_in_place(ctx, &q).to_wires_vec());
                    }
                }
                output
            },
        );
        assert_eq!(result.output_value.len(), 68 * Fq6::N_BITS);
        for (i, (raw, (c0, c1, c2))) in result
            .output_value
            .chunks_exact(Fq6::N_BITS)
            .zip(expected)
            .enumerate()
        {
            let row = NativeFq6::new(c0, c1, c2);
            assert_eq!(
                Fq6::from_bits(raw),
                Some(Fq6::as_montgomery(row)),
                "line {i}"
            );
        }
    }
}

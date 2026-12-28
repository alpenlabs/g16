//! BLS12-381 final exponentiation following ark_ec 0.5's Bls12Config chain.

use ark_bls12_381::Config;
use ark_ec::bls12::Bls12Config;
use ark_ff::BitIteratorBE;

use crate::{
    CircuitContext, WireId,
    gadgets::bls12_381::{Fq, Fq12, fq12::CompressedFq12},
};

/// Toggle right-to-left Karabina compressed cyclotomic squaring (true) vs
/// left-to-right Granger-Scott squaring (false) in `exp_by_x`.
pub(crate) const USE_KARABINA_EXP_BY_X: bool = true;

// Raise a nonzero f to (p^6 − 1)(p² + 1), entering the cyclotomic subgroup.
fn easy_part(circuit: &mut impl CircuitContext, f: &Fq12) -> (Fq12, WireId) {
    let (inverse, valid) = Fq12::inverse_montgomery(circuit, f);
    let conjugate = Fq12::conjugate(circuit, f);
    let u = Fq12::mul_montgomery(circuit, &conjugate, &inverse);
    let high = Fq12::frobenius_montgomery(circuit, &u, 2);
    let mut r = Fq12::mul_montgomery(circuit, &high, &u);

    // For f = 0 every coefficient is zero. Substitute one for the hard
    // part so cyclotomic squaring has a valid operand even on this path.
    let constant = &mut r.0[0].0[0].0[0];
    let one = Fq::montgomery_constant(1u8.into());
    *constant = Fq::select(circuit, constant, &one, valid);
    (r, valid)
}

// Left-to-right Granger-Scott binary exponentiation by the signed BLS parameter.
fn exp_by_x_granger_scott(circuit: &mut impl CircuitContext, f: &Fq12) -> Fq12 {
    let mut acc = f.clone();
    for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
        acc = Fq12::cyclotomic_square_montgomery(circuit, &acc);
        if bit {
            acc = Fq12::mul_montgomery(circuit, &acc, f);
        }
    }
    if Config::X_IS_NEGATIVE {
        acc = Fq12::conjugate(circuit, &acc);
    }
    acc
}

// Right-to-left Karabina exponentiation for |x| = 2^16 + 2^48 + 2^57 + 2^60 + 2^62 + 2^63.
// Keeps 57 squarings across runs [16, 32, 9] compressed, batch-decompresses the three
// checkpoints [c16, c48, c57] with one Fq inverse, finishes [57 -> 60 -> 62 -> 63] via
// 6 Granger-Scott squarings, and multiplies in a depth-3 tree.
fn exp_by_x_karabina(circuit: &mut impl CircuitContext, f: &Fq12) -> Fq12 {
    const EXPECTED_X: u64 = (1 << 16) | (1 << 48) | (1 << 57) | (1 << 60) | (1 << 62) | (1 << 63);
    const _: () = assert!(Config::X.len() == 1 && Config::X[0] == EXPECTED_X);

    let mut c = f.compress_karabina();
    for _ in 0..16 {
        c = CompressedFq12::square_montgomery(circuit, &c);
    }
    let c16 = c.clone();
    for _ in 0..32 {
        c = CompressedFq12::square_montgomery(circuit, &c);
    }
    let c48 = c.clone();
    for _ in 0..9 {
        c = CompressedFq12::square_montgomery(circuit, &c);
    }
    let c57 = c;

    let [f16, f48, f57] = Fq12::batch_decompress_karabina_montgomery(circuit, &[c16, c48, c57]);

    let mut f60 = f57.clone();
    for _ in 0..3 {
        f60 = Fq12::cyclotomic_square_montgomery(circuit, &f60);
    }
    let mut f62 = f60.clone();
    for _ in 0..2 {
        f62 = Fq12::cyclotomic_square_montgomery(circuit, &f62);
    }
    let f63 = Fq12::cyclotomic_square_montgomery(circuit, &f62);

    let p0 = Fq12::mul_montgomery(circuit, &f16, &f48);
    let p1 = Fq12::mul_montgomery(circuit, &f57, &f60);
    let p2 = Fq12::mul_montgomery(circuit, &f62, &f63);
    let p01 = Fq12::mul_montgomery(circuit, &p0, &p1);
    let mut acc = Fq12::mul_montgomery(circuit, &p01, &p2);

    if Config::X_IS_NEGATIVE {
        acc = Fq12::conjugate(circuit, &acc);
    }
    acc
}

// Binary exponentiation by the signed BLS parameter on cyclotomic inputs.
fn exp_by_x(circuit: &mut impl CircuitContext, f: &Fq12) -> Fq12 {
    if USE_KARABINA_EXP_BY_X {
        exp_by_x_karabina(circuit, f)
    } else {
        exp_by_x_granger_scott(circuit, f)
    }
}

/// Return the final pairing value and the Miller product's nonzero flag.
/// Both input and output are Montgomery residues. A false flag invalidates
/// the result even if its value would pass a subsequent comparison.
pub fn final_exponentiation_montgomery(
    circuit: &mut impl CircuitContext,
    f: &Fq12,
) -> (Fq12, WireId) {
    let (r, valid) = easy_part(circuit, f);

    // Retain the register names and order of ark_ec's hard part.
    let y0 = Fq12::cyclotomic_square_montgomery(circuit, &r);
    let y1 = exp_by_x(circuit, &r);
    let y2 = Fq12::conjugate(circuit, &r);
    let y1 = Fq12::mul_montgomery(circuit, &y1, &y2);
    let y2 = exp_by_x(circuit, &y1);
    let y1 = Fq12::conjugate(circuit, &y1);
    let y1 = Fq12::mul_montgomery(circuit, &y1, &y2);
    let y2 = exp_by_x(circuit, &y1);
    let y1 = Fq12::frobenius_montgomery(circuit, &y1, 1);
    let y1 = Fq12::mul_montgomery(circuit, &y1, &y2);
    let r = Fq12::mul_montgomery(circuit, &r, &y0);
    let y0 = exp_by_x(circuit, &y1);
    let y2 = exp_by_x(circuit, &y0);
    let y0 = Fq12::frobenius_montgomery(circuit, &y1, 2);
    let y1 = Fq12::conjugate(circuit, &y1);
    let y1 = Fq12::mul_montgomery(circuit, &y1, &y2);
    let y1 = Fq12::mul_montgomery(circuit, &y1, &y0);
    (Fq12::mul_montgomery(circuit, &r, &y1), valid)
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, Fq12 as NativeFq12};
    use ark_ff::{Field, PrimeField, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{
        circuit::{CircuitBuilder, FromWires, WiresObject},
        gadgets::bigint::BigUint,
    };

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the easy part with --release")]
    fn zero_supplies_one_to_the_hard_part_but_stays_invalid() {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            [false; Fq12::N_BITS],
            65536,
            |ctx, wires| {
                let (r, valid) = easy_part(ctx, &Fq12::from_wires(wires).unwrap());
                let mut output = r.to_wires_vec();
                output.push(valid);
                output
            },
        );
        let (valid, raw) = result.output_value.split_last().unwrap();
        assert!(!*valid);
        assert_eq!(
            Fq12::from_bits(raw),
            Some(Fq12::as_montgomery(NativeFq12::ONE))
        );
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the signed power with --release")]
    fn easy_part_and_signed_x_match_field_powers() {
        let f = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let p = BigUint::from(NativeFq::MODULUS);
        let exponent = (p.pow(6) - 1u8) * (p.pow(2) + 1u8);
        let easy = f.pow(exponent.to_u64_digits());
        let positive = easy.pow(Config::X);
        let signed = positive.inverse().unwrap();
        assert_ne!(signed, positive);

        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            Fq12::to_bits(Fq12::as_montgomery(f)),
            65536,
            |ctx, wires| {
                let f = Fq12::from_wires(wires).unwrap();
                let (r, valid) = easy_part(ctx, &f);
                let mut output = r.to_wires_vec();
                output.extend(exp_by_x(ctx, &r).to_wires_vec());
                output.push(valid);
                output
            },
        );
        let (valid, values) = result.output_value.split_last().unwrap();
        assert!(*valid);
        let (r, power) = values.split_at(Fq12::N_BITS);
        assert_eq!(Fq12::from_bits(r), Some(Fq12::as_montgomery(easy)));
        assert_eq!(Fq12::from_bits(power), Some(Fq12::as_montgomery(signed)));
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run Karabina exp_by_x with --release")]
    fn karabina_and_granger_scott_exp_by_x_match_on_one_and_random() {
        let f = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let p = BigUint::from(NativeFq::MODULUS);
        let exponent = (p.pow(6) - 1u8) * (p.pow(2) + 1u8);
        let easy = f.pow(exponent.to_u64_digits());

        for g in [NativeFq12::ONE, easy] {
            let expected = g.pow(Config::X).inverse().unwrap();
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq12::to_bits(Fq12::as_montgomery(g)),
                131072,
                |ctx, wires| {
                    let input = Fq12::from_wires(wires).unwrap();
                    let k = exp_by_x_karabina(ctx, &input);
                    let gs = exp_by_x_granger_scott(ctx, &input);
                    [k, gs].iter().flat_map(Fq12::to_wires_vec).collect()
                },
            );
            let (k_bits, gs_bits) = result.output_value.split_at(Fq12::N_BITS);
            let expected_mont = Some(Fq12::as_montgomery(expected));
            assert_eq!(Fq12::from_bits(k_bits), expected_mont);
            assert_eq!(Fq12::from_bits(gs_bits), expected_mont);
        }
    }
}

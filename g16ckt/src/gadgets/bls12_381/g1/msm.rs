use ark_ff::{AdditiveGroup, BigInteger, PrimeField, Zero};

use super::{Fq, G1Projective, NativeG1};
use crate::{
    CircuitContext, WireId,
    circuit::{FALSE_WIRE, FromWires, OffCircuitParam, TRUE_WIRE, WiresObject},
    component,
    gadgets::{basic, bls12_381::Fr},
};

// The table uses the actual projective coordinates, even for rescaled bases.
struct ConstantBase(NativeG1);

impl OffCircuitParam for ConstantBase {
    fn to_key_bytes(&self) -> Vec<u8> {
        [self.0.x, self.0.y, self.0.z]
            .into_iter()
            .flat_map(|c| c.into_bigint().to_bytes_le())
            .collect()
    }
}

impl G1Projective {
    // Select a native multiple of the shifted base, one Montgomery bit at a time.
    fn select_multiple(circuit: &mut impl CircuitContext, base: NativeG1, bits: &[WireId]) -> Self {
        let mut multiple = NativeG1::ZERO;
        let mut table = Vec::with_capacity(1 << bits.len());
        for _ in 0..1 << bits.len() {
            table.push(Self::to_montgomery_bits(&multiple));
            multiple += base;
        }
        let selected: [WireId; Self::N_BITS] = std::array::from_fn(|i| {
            let column: Vec<_> = table
                .iter()
                .map(|row| if row[i] { TRUE_WIRE } else { FALSE_WIRE })
                .collect();
            basic::multiplexer(circuit, &column, bits, bits.len())
        });
        Self::from_wires(&selected).unwrap()
    }

    // Fixed-base windows, as in BN254's scalar_mul_by_constant_base_montgomery.
    // At 255 bits the last selector has only five bits.
    #[component(offcircuit_args = "base")]
    fn scalar_mul_by_constant_base_montgomery(
        circuit: &mut impl CircuitContext,
        scalar: &Fr,
        base: &ConstantBase,
    ) -> Self {
        const WINDOW: usize = 10;
        let bits = scalar.to_wires_vec();
        let mut windows = bits.chunks(WINDOW);
        let mut shifted = base.0;
        let mut sum = Self::select_multiple(circuit, shifted, windows.next().unwrap());
        for window in windows {
            for _ in 0..WINDOW {
                shifted.double_in_place();
            }
            let term = Self::select_multiple(circuit, shifted, window);
            // Nonzero window values exceed the prefix, and their sum is below
            // the subgroup order for a canonical scalar. They cannot equal or cancel.
            sum = Self::add_montgomery(circuit, &sum, &term);
        }
        sum
    }

    /// Compute `bias + Σ scalars[i] · bases[i]` in Montgomery form.
    /// Supply trusted native subgroup points and canonical scalar wires.
    /// The result can be the identity. Verifier callers must check its Z.
    pub fn msm_with_constant_bases_montgomery(
        circuit: &mut impl CircuitContext,
        scalars: &[Fr],
        bases: &[NativeG1],
        bias: &NativeG1,
    ) -> Self {
        assert_eq!(scalars.len(), bases.len(), "one base per scalar required");
        let mut sum = Self {
            x: Fq::montgomery_constant(bias.x),
            y: Fq::montgomery_constant(bias.y),
            z: Fq::montgomery_constant(bias.z),
        };
        for (scalar, &base) in scalars.iter().zip(bases) {
            if base.is_zero() {
                continue;
            }
            let term =
                Self::scalar_mul_by_constant_base_montgomery(circuit, scalar, &ConstantBase(base));
            sum = Self::add_montgomery_complete(circuit, &sum, &term);
        }
        sum
    }
}

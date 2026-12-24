use ark_ff::{BigInteger, PrimeField};

use crate::{
    CircuitContext, WireId,
    ark::bls12_381::Fr as NativeFr,
    circuit::{FromWires, WiresArity, WiresObject},
    gadgets::bigint::{self, BigIntWires},
};

/// A BLS12-381 scalar on 255 ordinary little-endian wires.
/// Construction checks the width only. Check [`Fr::is_canonical`] on untrusted inputs.
#[derive(Clone, Debug)]
pub struct Fr(BigIntWires);

impl WiresArity for Fr {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fr {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.to_wires_vec()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(self.0.clone_from(wire_gen))
    }
}

impl FromWires for Fr {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        (wires.len() == Self::N_BITS).then(|| Self(BigIntWires::from_bits(wires.iter().copied())))
    }
}

impl Fr {
    pub const N_BITS: usize = NativeFr::MODULUS_BIT_SIZE as usize;

    /// Encode a native scalar as canonical little-endian bits on the host.
    pub fn to_bits(value: NativeFr) -> [bool; Self::N_BITS] {
        let integer = value.into_bigint();
        std::array::from_fn(|i| integer.get_bit(i))
    }

    /// Decode a native scalar on the host, rejecting wrong widths and integers at or above r.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFr> {
        if bits.len() != Self::N_BITS {
            return None;
        }
        NativeFr::from_bigint(BigInteger::from_bits_le(bits))
    }

    /// Return a wire that is true exactly when the scalar is below the modulus r.
    pub fn is_canonical(circuit: &mut impl CircuitContext, scalar: &Self) -> WireId {
        bigint::less_than_constant(circuit, &scalar.0, &NativeFr::MODULUS.into())
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::{AdditiveGroup, Field};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    #[test]
    fn exact_width_and_wire_order() {
        assert_eq!(Fr::ARITY, 255);
        assert!(Fr::from_bits(&[false; 254]).is_none());
        assert!(Fr::from_bits(&[false; 256]).is_none());

        let ids: Vec<_> = (2..258).map(WireId).collect();
        assert!(Fr::from_wires(&ids[..254]).is_none());
        assert!(Fr::from_wires(&ids).is_none());
        let scalar = Fr::from_wires(&ids[..255]).unwrap();
        assert_eq!(scalar.to_wires_vec(), ids[..255]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&scalar, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);
    }

    #[test]
    fn streaming_scalars_preserve_raw_bits_and_check_the_modulus() {
        let r = BigUint::from(NativeFr::MODULUS);
        let high = BigUint::from(1u8) << 254usize;
        for (integer, expected) in [
            (BigUint::ZERO, Some(NativeFr::ZERO)),
            (BigUint::from(1u8), Some(NativeFr::ONE)),
            (high.clone(), Some(NativeFr::from(high))),
            (&r - 1u8, Some(-NativeFr::ONE)),
            (r.clone(), None),
            (r + 1u8, None),
        ] {
            let bits: [bool; 255] = std::array::from_fn(|i| integer.bit(i as u64));
            assert_eq!(Fr::from_bits(&bits), expected);
            if let Some(value) = expected {
                assert_eq!(Fr::to_bits(value), bits);
            }
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 4096, |ctx, wires| {
                    let scalar = Fr::from_wires(wires).unwrap();
                    let mut out = scalar.to_wires_vec();
                    out.push(Fr::is_canonical(ctx, &scalar));
                    out
                });
            let (raw, valid) = result.output_value.split_at(255);
            assert_eq!(raw, bits);
            assert_eq!(valid, [expected.is_some()]);
        }
    }
}

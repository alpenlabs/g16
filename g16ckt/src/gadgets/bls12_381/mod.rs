//! BLS12-381 gadgets: field tower, curve groups, pairing and a Groth16 verifier.
//!
//! Elements of every field are carried in Montgomery form with `R = 2^381`.

#[cfg(test)]
mod blst_crosscheck;
pub mod compressed;
pub mod curve;
#[cfg(test)]
mod external_vectors;
pub mod fp;
pub mod fp12;
pub mod fp2;
pub mod fp6;
pub mod g1;
pub mod g2;
pub mod groth16;
pub mod pairing;
pub mod sample;

#[cfg(test)]
pub(crate) mod test_utils;

mod offcircuit {
    use ark_ff::{BigInteger, PrimeField};

    use crate::circuit::OffCircuitParam;

    impl OffCircuitParam for ark_bls12_381::Fq {
        fn to_key_bytes(&self) -> Vec<u8> {
            self.into_bigint().to_bytes_le()
        }
    }

    impl OffCircuitParam for ark_bls12_381::Fq2 {
        fn to_key_bytes(&self) -> Vec<u8> {
            [self.c0.to_key_bytes(), self.c1.to_key_bytes()].concat()
        }
    }

    impl OffCircuitParam for ark_bls12_381::Fq6 {
        fn to_key_bytes(&self) -> Vec<u8> {
            [
                self.c0.to_key_bytes(),
                self.c1.to_key_bytes(),
                self.c2.to_key_bytes(),
            ]
            .concat()
        }
    }

    impl OffCircuitParam for ark_bls12_381::Fq12 {
        fn to_key_bytes(&self) -> Vec<u8> {
            [self.c0.to_key_bytes(), self.c1.to_key_bytes()].concat()
        }
    }
}

/// `WiresObject`/`FromWires` for the argument tuples of two- and three-input components.
macro_rules! impl_wires_tuple {
    ($(($($T:ty),+)),+ $(,)?) => {
        $(
            impl crate::circuit::WiresObject for ($($T,)+) {
                #[allow(non_snake_case)]
                fn to_wires_vec(&self) -> Vec<crate::WireId> {
                    let mut out = Vec::new();
                    impl_wires_tuple!(@push self out [$($T),+] [0 1 2]);
                    out
                }

                fn clone_from(&self, wire_gen: &mut impl FnMut() -> crate::WireId) -> Self {
                    impl_wires_tuple!(@clone self wire_gen [$($T),+] [0 1 2] [])
                }
            }

            impl crate::circuit::FromWires for ($($T,)+) {
                #[allow(unused_assignments)]
                fn from_wires(wires: &[crate::WireId]) -> Option<Self> {
                    let mut offset = 0;
                    Some(($({
                        let v = <$T as crate::circuit::FromWires>::from_wires(&wires[offset..])?;
                        offset += <$T as crate::circuit::WiresArity>::ARITY;
                        v
                    },)+))
                }
            }
        )+
    };
    (@push $s:ident $out:ident [$T:ty $(, $rest:ty)*] [$i:tt $($is:tt)*]) => {
        $out.extend(crate::circuit::WiresObject::to_wires_vec(&$s.$i));
        impl_wires_tuple!(@push $s $out [$($rest),*] [$($is)*]);
    };
    (@push $s:ident $out:ident [] [$($is:tt)*]) => {};
    (@clone $s:ident $g:ident [$T:ty $(, $rest:ty)*] [$i:tt $($is:tt)*] [$($acc:expr),*]) => {
        impl_wires_tuple!(@clone $s $g [$($rest),*] [$($is)*] [$($acc,)* crate::circuit::WiresObject::clone_from(&$s.$i, $g)])
    };
    (@clone $s:ident $g:ident [] [$($is:tt)*] [$($acc:expr),*]) => {
        ($($acc,)*)
    };
}

impl_wires_tuple!(
    (fp2::Fp2, fp2::Fp2),
    (fp6::Fp6, fp6::Fp6),
    (fp6::Fp6, fp2::Fp2),
    (fp6::Fp6, fp2::Fp2, fp2::Fp2),
    (fp12::Fp12, fp12::Fp12),
    (g1::G1, g1::G1),
    (g2::G2, g2::G2),
    (g2::G2, fp2::Fp2, fp2::Fp2),
);

impl crate::circuit::WiresObject for (fp2::Fp2, crate::gadgets::bigint::BigIntWires) {
    fn to_wires_vec(&self) -> Vec<crate::WireId> {
        [self.0.to_wires_vec(), self.1.bits.clone()].concat()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> crate::WireId) -> Self {
        (self.0.clone_from(wire_gen), self.1.clone_from(wire_gen))
    }
}

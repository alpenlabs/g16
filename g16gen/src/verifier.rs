//! The verifier circuits g16gen can emit.

use g16ckt::{
    CircuitContext, WireId,
    circuit::{CircuitInput, EncodeInput},
    gadgets::{
        bls12_381::compressed::{
            Groth16Bls12CompressedInput, Groth16Bls12RawInput, bytes_to_bits,
            groth16_verify_compressed,
            groth16_verify_compressed_over_raw_public_input as bls12_381_verify,
        },
        groth16::{
            Groth16VerifyCompressedRawInput, groth16_verify_compressed_over_raw_public_input,
        },
    },
};

use crate::modes::{fanout_ctr::FanoutCounter, translate::TranslationMode};

/// A verifier input type together with the circuit that consumes it.
pub(crate) trait VerifierCircuit:
    CircuitInput + EncodeInput<FanoutCounter> + EncodeInput<TranslationMode>
{
    fn verify<C: CircuitContext>(circuit: &mut C, wires: &Self::WireRepr) -> WireId;

    /// 32 bytes stored in the v5a header to identify what the circuit verifies.
    fn memo(&self) -> [u8; 32];

    /// Primary input bits in wire allocation order.
    fn input_bits(&self) -> Vec<bool>;
}

impl<const N: usize> VerifierCircuit for Groth16VerifyCompressedRawInput<N> {
    fn verify<C: CircuitContext>(circuit: &mut C, wires: &Self::WireRepr) -> WireId {
        groth16_verify_compressed_over_raw_public_input(circuit, wires)
    }

    fn memo(&self) -> [u8; 32] {
        self.vk_hash_bytes
    }

    fn input_bits(&self) -> Vec<bool> {
        let mut bits = bytes_to_bits(&self.public.byte_arr);
        bits.extend_from_slice(&self.proof);
        bits
    }
}

impl<const N: usize> VerifierCircuit for Groth16Bls12RawInput<N> {
    fn verify<C: CircuitContext>(circuit: &mut C, wires: &Self::WireRepr) -> WireId {
        bls12_381_verify(circuit, wires)
    }

    fn memo(&self) -> [u8; 32] {
        self.vk_digest()
    }

    fn input_bits(&self) -> Vec<bool> {
        Groth16Bls12RawInput::input_bits(self)
    }
}

impl VerifierCircuit for Groth16Bls12CompressedInput {
    fn verify<C: CircuitContext>(circuit: &mut C, wires: &Self::WireRepr) -> WireId {
        groth16_verify_compressed(circuit, wires)
    }

    fn memo(&self) -> [u8; 32] {
        Groth16Bls12CompressedInput::memo(self)
    }

    fn input_bits(&self) -> Vec<bool> {
        Groth16Bls12CompressedInput::input_bits(self)
    }
}

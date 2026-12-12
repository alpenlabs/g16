//! The verifier circuits g16gen can emit.

use g16ckt::{
    CircuitContext, WireId,
    circuit::{CircuitInput, EncodeInput},
    gadgets::{
        bls12_381::compressed::{
            Groth16Bls12CompressedInput, Groth16Bls12RawInput, Groth16Bls12RawInputWires,
            bytes_to_bits, groth16_verify_compressed,
            groth16_verify_compressed_over_raw_public_input as bls12_381_verify, message_bit_stub,
        },
        groth16::{
            Groth16VerifyCompressedRawInput, groth16_verify_compressed_over_raw_public_input,
        },
    },
};

use crate::{
    circuit_args::{INPUT_MESSAGE_LEN, MessageBitStub, STUB_SELECTOR_BYTE},
    modes::{fanout_ctr::FanoutCounter, translate::TranslationMode},
};

/// Raw-message input length of the stub circuit.
const STUB_MESSAGE_LEN: usize = INPUT_MESSAGE_LEN;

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

impl CircuitInput for MessageBitStub {
    type WireRepr = Groth16Bls12RawInputWires<STUB_MESSAGE_LEN>;

    fn allocate(&self, issue: impl FnMut() -> WireId) -> Self::WireRepr {
        self.0.allocate(issue)
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        Groth16Bls12RawInput::collect_wire_ids(repr)
    }
}

impl EncodeInput<FanoutCounter> for MessageBitStub {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut FanoutCounter) {
        self.0.encode(repr, cache)
    }
}

impl EncodeInput<TranslationMode> for MessageBitStub {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut TranslationMode) {
        self.0.encode(repr, cache)
    }
}

impl VerifierCircuit for MessageBitStub {
    fn verify<C: CircuitContext>(circuit: &mut C, wires: &Self::WireRepr) -> WireId {
        message_bit_stub(circuit, wires, STUB_SELECTOR_BYTE)
    }

    /// All zero: the stub is not tied to a verifying key.
    fn memo(&self) -> [u8; 32] {
        [0; 32]
    }

    fn input_bits(&self) -> Vec<bool> {
        self.0.input_bits()
    }
}

//! Groth16 over BLS12-381 from a 192-byte compressed proof.
//!
//! The proof is `A (48 B) || B (96 B) || C (48 B)` in the Zcash compressed encoding that
//! arkworks and most BLS12-381 libraries use: big-endian coordinates, and the top three
//! bits of the first byte are the compression, infinity and sort flags. G2 writes `x.c1`
//! before `x.c0`. Points are decompressed inside the circuit, so the evaluator's input is
//! exactly the serialized proof.
//!
//! [`groth16_verify_compressed_over_raw_public_input`] additionally derives the single
//! public input from a raw byte message: `BLAKE3(message)` read big-endian with the top
//! three bits cleared, the same reduction the BN254 verifier uses.

use ark_bls12_381::Bls12_381;
use ark_ff::PrimeField;
use ark_groth16::VerifyingKey;
use ark_serialize::CanonicalSerialize;

use super::{
    fp::{self, ArkFp},
    fp2::{ArkFp2, Fp2, and_all, not},
    g1::{self, ArkFr, FR_BITS, G1},
    g2::{self, G2},
    groth16::groth16_verify_points,
};
use crate::{
    CircuitContext, Gate, GateType, WireId,
    circuit::{CircuitInput, CircuitMode, EncodeInput, FALSE_WIRE, WiresObject},
    gadgets::{
        bigint::{BigIntWires, BigUint, bits_from_biguint_with_len},
        hash::blake3::{InputMessage, InputMessageWires, blake3_hash},
    },
};

pub const G1_BYTES: usize = 48;
pub const G2_BYTES: usize = 96;
pub const PROOF_BYTES: usize = 2 * G1_BYTES + G2_BYTES;

/// Bits of a serialized byte string, least significant bit of each byte first.
pub fn bytes_to_bits(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|&b| (0..8).map(move |i| (b >> i) & 1 == 1))
        .collect()
}

/// One 48-byte big-endian field element with its flag bits split off.
struct EncodedFp {
    /// The low 381 bits, little-endian.
    value: BigIntWires,
    compressed: WireId,
    infinity: WireId,
    sort: WireId,
}

fn split_fp(bits: &[WireId]) -> EncodedFp {
    assert_eq!(bits.len(), G1_BYTES * 8);
    let bit = |k: usize| bits[8 * (G1_BYTES - 1 - k / 8) + k % 8];
    EncodedFp {
        value: BigIntWires::from_bits((0..fp::N_BITS).map(bit)),
        compressed: bits[7],
        infinity: bits[6],
        sort: bits[5],
    }
}

/// Flags of a finite, compressed point: compression set, infinity clear.
fn flags_ok<C: CircuitContext>(circuit: &mut C, e: &EncodedFp) -> WireId {
    let finite = not(circuit, e.infinity);
    and_all(circuit, [e.compressed, finite])
}

/// Decompress a 48-byte G1 point into Montgomery-form affine coordinates.
///
/// The flag is set iff the encoding is a canonical, finite, compressed point of G1.
pub fn decompress_g1<C: CircuitContext>(circuit: &mut C, bits: &[WireId]) -> (G1, WireId) {
    let e = split_fp(bits);
    let flags = flags_ok(circuit, &e);
    let canonical = fp::is_canonical(circuit, &e.value);

    let x = fp::to_montgomery(circuit, &e.value);
    let x2 = fp::square(circuit, &x);
    let x3 = fp::mul(circuit, &x2, &x);
    let rhs = fp::add_constant(circuit, &x3, &ArkFp::from(4u32));
    let (y, on_curve) = fp::sqrt(circuit, &rhs);

    let largest = fp::is_lexicographically_largest(circuit, &y);
    let flip = xor(circuit, largest, e.sort);
    let neg_y = fp::neg(circuit, &y);
    let y = fp::select(circuit, &neg_y, &y, flip);

    let p = G1::from_affine(x, y);
    let in_subgroup = g1::g1_is_in_subgroup(circuit, &p);
    let valid = and_all(circuit, [flags, canonical, on_curve, in_subgroup]);
    (p, valid)
}

/// Decompress a 96-byte G2 point into Montgomery-form affine coordinates.
///
/// The flag is set iff the encoding is a canonical, finite, compressed point of G2.
pub fn decompress_g2<C: CircuitContext>(circuit: &mut C, bits: &[WireId]) -> (G2, WireId) {
    assert_eq!(bits.len(), G2_BYTES * 8);
    let hi = split_fp(&bits[..G1_BYTES * 8]);
    let lo = split_fp(&bits[G1_BYTES * 8..]);
    let flags = flags_ok(circuit, &hi);
    // the second element carries no flags
    let lo_flags_clear = {
        let any = or(circuit, lo.compressed, lo.infinity);
        let any = or(circuit, any, lo.sort);
        not(circuit, any)
    };
    let canonical = [
        fp::is_canonical(circuit, &hi.value),
        fp::is_canonical(circuit, &lo.value),
    ];

    let x = Fp2 {
        c0: fp::to_montgomery(circuit, &lo.value),
        c1: fp::to_montgomery(circuit, &hi.value),
    };
    let x2 = Fp2::square(circuit, &x);
    let x3 = Fp2::mul(circuit, &x2, &x);
    let b = ArkFp2::new(ArkFp::from(4u32), ArkFp::from(4u32));
    let rhs = Fp2::add_constant(circuit, &x3, &b);
    let (y, on_curve) = Fp2::sqrt(circuit, &rhs);

    let largest = Fp2::is_lexicographically_largest(circuit, &y);
    let flip = xor(circuit, largest, hi.sort);
    let neg_y = Fp2::neg(circuit, &y);
    let y = Fp2::select(circuit, &neg_y, &y, flip);

    let p = G2::from_affine(x, y);
    let in_subgroup = g2::g2_is_in_subgroup(circuit, &p);
    let valid = and_all(
        circuit,
        canonical
            .into_iter()
            .chain([flags, lo_flags_clear, on_curve, in_subgroup]),
    );
    (p, valid)
}

fn xor<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId) -> WireId {
    let w = circuit.issue_wire();
    circuit.add_gate(crate::Gate::xor(a, b, w));
    w
}

fn or<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId) -> WireId {
    let w = circuit.issue_wire();
    circuit.add_gate(crate::Gate::or(a, b, w));
    w
}

/// Serialized compressed proof, [`PROOF_BYTES`] bytes, least significant bit first.
#[derive(Debug, Clone)]
pub struct CompressedProofWires(pub Vec<WireId>);

impl CompressedProofWires {
    pub fn new(mut issue: impl FnMut() -> WireId) -> Self {
        Self((0..PROOF_BYTES * 8).map(|_| issue()).collect())
    }

    /// Decompress `(A, B, C)` and a flag that is set iff all three are valid encodings.
    pub fn decompress<C: CircuitContext>(&self, circuit: &mut C) -> (G1, G2, G1, WireId) {
        let (a_bits, rest) = self.0.split_at(G1_BYTES * 8);
        let (b_bits, c_bits) = rest.split_at(G2_BYTES * 8);
        let (a, a_ok) = decompress_g1(circuit, a_bits);
        let (b, b_ok) = decompress_g2(circuit, b_bits);
        let (c, c_ok) = decompress_g1(circuit, c_bits);
        let valid = and_all(circuit, [a_ok, b_ok, c_ok]);
        (a, b, c, valid)
    }
}

impl WiresObject for CompressedProofWires {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.clone()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self::new(wire_gen)
    }
}

/// Public scalars plus a compressed proof.
#[derive(Clone, Debug)]
pub struct Groth16Bls12CompressedInput {
    pub public: Vec<ArkFr>,
    pub proof: [u8; PROOF_BYTES],
    pub vk: VerifyingKey<Bls12_381>,
}

#[derive(Clone, Debug)]
pub struct Groth16Bls12CompressedInputWires {
    /// Little-endian scalar bits, `FR_BITS` each.
    pub public: Vec<BigIntWires>,
    pub proof: CompressedProofWires,
    pub vk: VerifyingKey<Bls12_381>,
}

impl Groth16Bls12CompressedInput {
    /// `BLAKE3("scalars" || compressed verifying key)`, distinct from the raw-message
    /// form's [`Groth16Bls12RawInput::vk_digest`] of the same key.
    pub fn memo(&self) -> [u8; 32] {
        let mut bytes = b"scalars".to_vec();
        self.vk
            .serialize_compressed(&mut bytes)
            .expect("serialize verifying key");
        *blake3::hash(&bytes).as_bytes()
    }

    /// Input bits in allocation order: each scalar little-endian in `FR_BITS` bits, then proof.
    pub fn input_bits(&self) -> Vec<bool> {
        let mut bits: Vec<bool> = self
            .public
            .iter()
            .flat_map(|s| {
                let value: BigUint = s.into_bigint().into();
                bits_from_biguint_with_len(&value, FR_BITS).unwrap()
            })
            .collect();
        bits.extend(bytes_to_bits(&self.proof));
        bits
    }
}

impl CircuitInput for Groth16Bls12CompressedInput {
    type WireRepr = Groth16Bls12CompressedInputWires;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        Groth16Bls12CompressedInputWires {
            public: self
                .public
                .iter()
                .map(|_| BigIntWires::new(&mut issue, FR_BITS))
                .collect(),
            proof: CompressedProofWires::new(&mut issue),
            vk: self.vk.clone(),
        }
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.public
            .iter()
            .flat_map(|w| w.bits.iter().copied())
            .chain(repr.proof.0.iter().copied())
            .collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for Groth16Bls12CompressedInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (wires, s) in repr.public.iter().zip(&self.public) {
            let value: BigUint = s.into_bigint().into();
            let bits = bits_from_biguint_with_len(&value, FR_BITS).unwrap();
            for (w, b) in wires.bits.iter().zip(bits.iter()) {
                cache.feed_wire(*w, *b);
            }
        }
        for (w, b) in repr.proof.0.iter().zip(bytes_to_bits(&self.proof)) {
            cache.feed_wire(*w, b);
        }
    }
}

/// Returns a wire that is 1 iff the compressed proof decodes and verifies.
pub fn groth16_verify_compressed<C: CircuitContext>(
    circuit: &mut C,
    input: &Groth16Bls12CompressedInputWires,
) -> WireId {
    let (a, b, c, decoded) = input.proof.decompress(circuit);
    let verified = groth16_verify_points(circuit, &input.public, &a, &b, &c, &input.vk);
    and_all(circuit, [decoded, verified])
}

/// A raw byte message, hashed in-circuit into the single public input, plus a compressed proof.
#[derive(Clone, Debug)]
pub struct Groth16Bls12RawInput<const N: usize> {
    pub public: InputMessage<N>,
    pub proof: [u8; PROOF_BYTES],
    pub vk: VerifyingKey<Bls12_381>,
}

#[derive(Clone, Debug)]
pub struct Groth16Bls12RawInputWires<const N: usize> {
    pub public: InputMessageWires<N>,
    pub proof: CompressedProofWires,
    pub vk: VerifyingKey<Bls12_381>,
}

impl<const N: usize> Groth16Bls12RawInput<N> {
    /// `BLAKE3` of the compressed verifying key.
    pub fn vk_digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        self.vk
            .serialize_compressed(&mut bytes)
            .expect("serialize verifying key");
        *blake3::hash(&bytes).as_bytes()
    }

    /// Input bits in allocation order: message, then proof.
    pub fn input_bits(&self) -> Vec<bool> {
        let mut bits = bytes_to_bits(&self.public.byte_arr);
        bits.extend(bytes_to_bits(&self.proof));
        bits
    }
}

impl<const N: usize> WiresObject for Groth16Bls12RawInputWires<N> {
    fn to_wires_vec(&self) -> Vec<WireId> {
        Groth16Bls12RawInput::collect_wire_ids(self)
    }

    fn clone_from(&self, issue: &mut impl FnMut() -> WireId) -> Self {
        Self {
            public: self.public.clone_from(issue),
            proof: self.proof.clone_from(issue),
            vk: self.vk.clone(),
        }
    }
}

impl<const N: usize> CircuitInput for Groth16Bls12RawInput<N> {
    type WireRepr = Groth16Bls12RawInputWires<N>;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        Groth16Bls12RawInputWires {
            public: InputMessageWires::new(&mut issue),
            proof: CompressedProofWires::new(&mut issue),
            vk: self.vk.clone(),
        }
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        let mut ids = repr.public.to_wires_vec();
        ids.extend(repr.proof.to_wires_vec());
        ids
    }
}

impl<const N: usize, M: CircuitMode<WireValue = bool>> EncodeInput<M> for Groth16Bls12RawInput<N> {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        self.public.encode(&repr.public, cache);
        for (w, b) in repr.proof.0.iter().zip(bytes_to_bits(&self.proof)) {
            cache.feed_wire(*w, b);
        }
    }
}

/// The public input a raw message stands for: `BLAKE3(message)` big-endian, top 3 bits cleared.
pub fn raw_public_input_scalar(message: &[u8]) -> ArkFr {
    let mut digest = *blake3::hash(message).as_bytes();
    digest[0] &= 0x1f;
    ArkFr::from_be_bytes_mod_order(&digest)
}

/// Returns a wire that is 1 iff the compressed proof verifies with public input
/// [`raw_public_input_scalar`] of the message.
pub fn groth16_verify_compressed_over_raw_public_input<const N: usize, C: CircuitContext>(
    circuit: &mut C,
    input: &Groth16Bls12RawInputWires<N>,
) -> WireId {
    let digest = blake3_hash(circuit, input.public);
    // digest bytes are big-endian with bits least significant first; read as a
    // little-endian integer and keep the low 253 bits
    let bits: Vec<WireId> = digest
        .value
        .iter()
        .rev()
        .flat_map(|byte| byte.0)
        .take(253)
        .chain(std::iter::repeat_n(FALSE_WIRE, FR_BITS - 253))
        .collect();
    let scalar = BigIntWires::from_bits(bits);

    let (a, b, c, decoded) = input.proof.decompress(circuit);
    let verified = groth16_verify_points(circuit, &[scalar], &a, &b, &c, &input.vk);
    and_all(circuit, [decoded, verified])
}

/// A stand-in for [`groth16_verify_compressed_over_raw_public_input`] with the same input
/// wires and a trivial function: the output is the least significant bit of byte
/// `selector_byte` of the message.
///
/// Every input wire feeds a gate, so consumers that garble the circuit handle all of them.
pub fn message_bit_stub<const N: usize, C: CircuitContext>(
    circuit: &mut C,
    input: &Groth16Bls12RawInputWires<N>,
    selector_byte: usize,
) -> WireId {
    let message = input.public.to_wires_vec();
    let selector = message[selector_byte * 8];
    let all = and_all(
        circuit,
        message.into_iter().chain(input.proof.0.iter().copied()),
    );
    // all ^ all is always 0, so the OR below passes the selector through
    let zero = circuit.issue_wire();
    circuit.add_gate(Gate::new(GateType::Xor, all, all, zero));
    let out = circuit.issue_wire();
    circuit.add_gate(Gate::new(GateType::Or, zero, selector, out));
    out
}

#[cfg(test)]
mod tests;

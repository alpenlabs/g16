//! Differential tests against `blst`, which shares no code with arkworks.
//!
//! Points, pairings and verdicts come from `blst`; arkworks types appear only as
//! containers for coordinates read out of `blst` byte encodings.

use num_bigint::BigUint;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::{
    compressed::{G1_BYTES, G2_BYTES, PROOF_BYTES, decompress_g1, decompress_g2},
    fp::{self, ArkFp},
    fp2::{ArkFp2, Fp2},
    g2::ArkG2Affine,
    pairing::{G2Arg, final_exponentiation, multi_miller_loop},
    sample::SampleProof,
    test_utils::{fp12_limbs, run_bits, run_fp_circuit},
};
use crate::{WireId, gadgets::bigint::BigIntWires};

mod native {
    use blst::*;

    pub type P1 = blst_p1_affine;
    pub type P2 = blst_p2_affine;
    pub type Gt = blst_fp12;

    pub fn fp_be(x: &blst_fp) -> [u8; 48] {
        let mut out = [0u8; 48];
        unsafe { blst_bendian_from_fp(out.as_mut_ptr(), x) };
        out
    }

    /// `g * s` for a little-endian scalar.
    pub fn g1_mul(s: &[u8; 32]) -> P1 {
        let mut p = blst_p1::default();
        let mut a = P1::default();
        unsafe {
            blst_p1_mult(&mut p, blst_p1_generator(), s.as_ptr(), 255);
            blst_p1_to_affine(&mut a, &p);
        }
        a
    }

    pub fn g2_mul(s: &[u8; 32]) -> P2 {
        let mut p = blst_p2::default();
        let mut a = P2::default();
        unsafe {
            blst_p2_mult(&mut p, blst_p2_generator(), s.as_ptr(), 255);
            blst_p2_to_affine(&mut a, &p);
        }
        a
    }

    pub fn compress_g1(p: &P1) -> [u8; 48] {
        let mut out = [0u8; 48];
        unsafe { blst_p1_affine_compress(out.as_mut_ptr(), p) };
        out
    }

    pub fn compress_g2(p: &P2) -> [u8; 96] {
        let mut out = [0u8; 96];
        unsafe { blst_p2_affine_compress(out.as_mut_ptr(), p) };
        out
    }

    /// Decode a point the way the circuit must: canonical, on the curve, finite, in G1.
    pub fn uncompress_g1(bytes: &[u8]) -> Option<P1> {
        let mut p = P1::default();
        let ok = unsafe {
            blst_p1_uncompress(&mut p, bytes.as_ptr()) == BLST_ERROR::BLST_SUCCESS
                && !blst_p1_affine_is_inf(&p)
                && blst_p1_affine_in_g1(&p)
        };
        ok.then_some(p)
    }

    pub fn uncompress_g2(bytes: &[u8]) -> Option<P2> {
        let mut p = P2::default();
        let ok = unsafe {
            blst_p2_uncompress(&mut p, bytes.as_ptr()) == BLST_ERROR::BLST_SUCCESS
                && !blst_p2_affine_is_inf(&p)
                && blst_p2_affine_in_g2(&p)
        };
        ok.then_some(p)
    }

    /// `prod e(P_i, Q_i)`, fully reduced.
    pub fn pairing(pairs: &[(&P1, &P2)]) -> Gt {
        let mut acc = Gt::default();
        unsafe {
            for (i, (p, q)) in pairs.iter().enumerate() {
                let mut ml = Gt::default();
                blst_miller_loop(&mut ml, *q, *p);
                if i == 0 {
                    acc = ml;
                } else {
                    let prev = acc;
                    blst_fp12_mul(&mut acc, &prev, &ml);
                }
            }
            let ml = acc;
            blst_final_exp(&mut acc, &ml);
        }
        acc
    }

    pub fn gt_eq(a: &Gt, b: &Gt) -> bool {
        unsafe { blst_fp12_is_equal(a, b) }
    }

    /// Coefficients in tower order `c0.c0.c0, c0.c0.c1, c0.c1.c0, ..., c1.c2.c1`.
    pub fn gt_coeffs(f: &Gt) -> Vec<[u8; 48]> {
        f.fp6
            .iter()
            .flat_map(|x| x.fp2.iter())
            .flat_map(|x| x.fp.iter())
            .map(fp_be)
            .collect()
    }

    /// `a + b * s` for a little-endian scalar.
    pub fn g1_add_mul(a: &P1, b: &P1, s: &[u8; 32]) -> P1 {
        let (mut ap, mut bp, mut bs, mut sum) = (
            blst_p1::default(),
            blst_p1::default(),
            blst_p1::default(),
            blst_p1::default(),
        );
        let mut out = P1::default();
        unsafe {
            blst_p1_from_affine(&mut ap, a);
            blst_p1_from_affine(&mut bp, b);
            blst_p1_mult(&mut bs, &bp, s.as_ptr(), 255);
            blst_p1_add_or_double(&mut sum, &ap, &bs);
            blst_p1_to_affine(&mut out, &sum);
        }
        out
    }

    pub fn neg_g2(p: &P2) -> P2 {
        let mut q = blst_p2::default();
        let mut out = P2::default();
        unsafe {
            blst_p2_from_affine(&mut q, p);
            blst_p2_cneg(&mut q, true);
            blst_p2_to_affine(&mut out, &q);
        }
        out
    }
}

/// Groth16 over BLS12-381 with every group operation done by `blst`.
///
/// `vk` is the arkworks compressed verifying key layout:
/// `alpha (48) || beta (96) || gamma (96) || delta (96) || len u64 LE || abc_i (48 each)`,
/// and `public_le` holds one little-endian scalar per `abc_i` after the first.
pub(super) fn blst_groth16_verify(
    vk: &[u8],
    proof: &[u8; PROOF_BYTES],
    public_le: &[[u8; 32]],
) -> bool {
    let abc_len = u64::from_le_bytes(vk[336..344].try_into().unwrap()) as usize;
    assert_eq!(abc_len, public_le.len() + 1);
    assert_eq!(vk.len(), 344 + abc_len * 48);
    let g1 = |b: &[u8]| native::uncompress_g1(b).expect("vk G1 point");
    let g2 = |b: &[u8]| native::uncompress_g2(b).expect("vk G2 point");
    let (alpha, beta, gamma, delta) = (
        g1(&vk[..48]),
        g2(&vk[48..144]),
        g2(&vk[144..240]),
        g2(&vk[240..336]),
    );
    let abc = |i: usize| g1(&vk[344 + 48 * i..392 + 48 * i]);
    let vk_x = public_le.iter().enumerate().fold(abc(0), |acc, (i, s)| {
        native::g1_add_mul(&acc, &abc(i + 1), s)
    });

    let (Some(a), Some(b), Some(c)) = (
        native::uncompress_g1(&proof[..G1_BYTES]),
        native::uncompress_g2(&proof[G1_BYTES..G1_BYTES + G2_BYTES]),
        native::uncompress_g1(&proof[G1_BYTES + G2_BYTES..]),
    ) else {
        return false;
    };
    let lhs = native::pairing(&[(&a, &b)]);
    let rhs = native::pairing(&[(&alpha, &beta), (&vk_x, &gamma), (&c, &delta)]);
    native::gt_eq(&lhs, &rhs)
}

/// `BLAKE3(message)` read big-endian with the top 3 bits cleared, as little-endian bytes.
fn raw_public_input_le(message: &[u8]) -> [u8; 32] {
    let mut be = *blake3::hash(message).as_bytes();
    be[0] &= 0x1f;
    be.reverse();
    be
}

fn ark_fp(x: &blst::blst_fp) -> ArkFp {
    fp::from_biguint(&BigUint::from_bytes_be(&native::fp_be(x)))
}

fn ark_fp2(x: &blst::blst_fp2) -> ArkFp2 {
    ArkFp2::new(ark_fp(&x.fp[0]), ark_fp(&x.fp[1]))
}

fn ark_fp_be(bytes: &[u8; 48]) -> ArkFp {
    fp::from_biguint(&BigUint::from_bytes_be(bytes))
}

fn random_scalar(rng: &mut ChaCha20Rng) -> [u8; 32] {
    let mut s: [u8; 32] = rng.r#gen();
    s[31] &= 0x3f;
    s
}

#[test]
fn test_pairing_matches_blst() {
    let mut rng = ChaCha20Rng::seed_from_u64(101);
    let p1 = native::g1_mul(&random_scalar(&mut rng));
    let p2 = native::g1_mul(&random_scalar(&mut rng));
    let q1 = native::g2_mul(&random_scalar(&mut rng));
    let q2 = native::g2_mul(&random_scalar(&mut rng));

    // q1 enters as wires, q2 as a host constant like the verifier's -gamma and -delta
    let q2_const = ArkG2Affine::new(ark_fp2(&q2.x), ark_fp2(&q2.y));
    let inputs = vec![
        ark_fp(&p1.x),
        ark_fp(&p1.y),
        ark_fp(&p2.x),
        ark_fp(&p2.y),
        ark_fp(&q1.x.fp[0]),
        ark_fp(&q1.x.fp[1]),
        ark_fp(&q1.y.fp[0]),
        ark_fp(&q1.y.fp[1]),
    ];
    let out = run_fp_circuit(&inputs, |c, w| {
        let q1 = G2Arg::Wires(
            Fp2 {
                c0: w[4].clone(),
                c1: w[5].clone(),
            },
            Fp2 {
                c0: w[6].clone(),
                c1: w[7].clone(),
            },
        );
        let ml = multi_miller_loop(
            c,
            &[(w[0].clone(), w[1].clone()), (w[2].clone(), w[3].clone())],
            vec![q1, G2Arg::Constant(q2_const)],
        );
        fp12_limbs(&final_exponentiation(c, &ml).0)
    });

    let want: Vec<ArkFp> = native::gt_coeffs(&native::pairing(&[(&p1, &q1), (&p2, &q2)]))
        .iter()
        .map(ark_fp_be)
        .collect();
    assert_eq!(out, want);
}

fn run_decompress(
    bytes: &[u8],
    f: impl Fn(&mut super::test_utils::Ctx, &[WireId]) -> (Vec<BigIntWires>, WireId),
) -> (Vec<ArkFp>, bool) {
    let out = run_bits(
        vec![(BigUint::from_bytes_le(bytes), bytes.len() * 8)],
        |c, w| {
            let (coords, ok) = f(c, &w[0].bits);
            coords
                .iter()
                .flat_map(|x| fp::from_montgomery_wires(c, x).bits)
                .chain([ok])
                .collect()
        },
    );
    let (ok, coords) = out.split_last().unwrap();
    let coords = coords
        .chunks(fp::N_BITS)
        .map(|bits| {
            let n = bits
                .iter()
                .rev()
                .fold(BigUint::ZERO, |acc, &b| (acc << 1) + u32::from(b));
            fp::from_biguint(&n)
        })
        .collect();
    (coords, *ok)
}

/// Compressed encodings with the compression flag set and random sort flag and x.
fn random_encodings(rng: &mut ChaCha20Rng, len: usize, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|_| {
            let mut b: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
            b[0] = 0x80 | (b[0] & 0x3f);
            if len == G2_BYTES {
                b[G1_BYTES] &= 0x1f;
            }
            b
        })
        .collect()
}

#[test]
fn test_decompress_g1_matches_blst() {
    let mut rng = ChaCha20Rng::seed_from_u64(102);
    let mut cases: Vec<Vec<u8>> = (0..2)
        .map(|_| native::compress_g1(&native::g1_mul(&random_scalar(&mut rng))).to_vec())
        .collect();
    cases.extend(random_encodings(&mut rng, G1_BYTES, 6));

    let mut accepted = 0;
    for bytes in cases {
        let (coords, ok) = run_decompress(&bytes, |c, w| {
            let (p, ok) = decompress_g1(c, w);
            (vec![p.x, p.y], ok)
        });
        let want = native::uncompress_g1(&bytes);
        assert_eq!(ok, want.is_some(), "verdict differs on {bytes:02x?}");
        if let Some(p) = want {
            accepted += 1;
            assert_eq!(coords, vec![ark_fp(&p.x), ark_fp(&p.y)]);
        }
    }
    assert!(accepted >= 2);
}

#[test]
fn test_decompress_g2_matches_blst() {
    let mut rng = ChaCha20Rng::seed_from_u64(103);
    let mut cases: Vec<Vec<u8>> = (0..2)
        .map(|_| native::compress_g2(&native::g2_mul(&random_scalar(&mut rng))).to_vec())
        .collect();
    cases.extend(random_encodings(&mut rng, G2_BYTES, 4));

    let mut accepted = 0;
    for bytes in cases {
        let (coords, ok) = run_decompress(&bytes, |c, w| {
            let (p, ok) = decompress_g2(c, w);
            (vec![p.x.c0, p.x.c1, p.y.c0, p.y.c1], ok)
        });
        let want = native::uncompress_g2(&bytes);
        assert_eq!(ok, want.is_some(), "verdict differs on {bytes:02x?}");
        if let Some(p) = want {
            accepted += 1;
            assert_eq!(
                coords,
                vec![
                    ark_fp(&p.x.fp[0]),
                    ark_fp(&p.x.fp[1]),
                    ark_fp(&p.y.fp[0]),
                    ark_fp(&p.y.fp[1]),
                ]
            );
        }
    }
    assert!(accepted >= 2);
}

fn aptos_json() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../testdata/bls12_381/aptos_bls12381_groth16.json"
    ))
    .unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The Aptos verifying key re-encoded in the arkworks compressed layout.
fn aptos_vk_and_proof() -> (Vec<u8>, [u8; PROOF_BYTES], [u8; 32]) {
    let json = aptos_json();
    let hex = |v: &serde_json::Value| unhex(v["hex"].as_str().unwrap());
    let mut vk = [
        hex(&json["vk_alpha_g1"]),
        hex(&json["vk_beta_g2"]),
        hex(&json["vk_gamma_g2"]),
        hex(&json["vk_delta_g2"]),
        2u64.to_le_bytes().to_vec(),
    ]
    .concat();
    for p in json["vk_gamma_abc_g1"].as_array().unwrap() {
        vk.extend(hex(p));
    }
    let proof = [
        hex(&json["proof_a"]),
        hex(&json["proof_b"]),
        hex(&json["proof_c"]),
    ]
    .concat();
    let public = hex(&json["public_inputs"][0]);
    (vk, proof.try_into().unwrap(), public.try_into().unwrap())
}

#[test]
fn test_aptos_vector_verifies_under_blst() {
    let (vk, proof, public) = aptos_vk_and_proof();
    assert!(blst_groth16_verify(&vk, &proof, &[public]));

    let mut changed = public;
    changed[0] ^= 1;
    assert!(!blst_groth16_verify(&vk, &proof, &[changed]));
}

#[test]
fn test_aptos_precomputed_values_match_blst() {
    let json = aptos_json();
    let hex = |k: &str| unhex(json[k]["hex"].as_str().unwrap());
    let alpha = native::uncompress_g1(&hex("vk_alpha_g1")).unwrap();
    let beta = native::uncompress_g2(&hex("vk_beta_g2")).unwrap();

    // arkworks uncompressed Fq12: twelve little-endian base-field elements in tower order
    let want: Vec<Vec<u8>> = hex("pvk_alpha_g1_beta_g2")
        .chunks(48)
        .map(|c| c.iter().rev().copied().collect())
        .collect();
    let got: Vec<Vec<u8>> = native::gt_coeffs(&native::pairing(&[(&alpha, &beta)]))
        .iter()
        .map(|c| c.to_vec())
        .collect();
    assert_eq!(got, want);

    for (vk_key, neg_key) in [
        ("vk_gamma_g2", "pvk_gamma_g2_neg"),
        ("vk_delta_g2", "pvk_delta_g2_neg"),
    ] {
        let p = native::uncompress_g2(&hex(vk_key)).unwrap();
        let neg = native::uncompress_g2(&hex(neg_key)).unwrap();
        assert_eq!(
            native::compress_g2(&native::neg_g2(&p)),
            native::compress_g2(&neg)
        );
    }
}

/// The message and seed `pipeline sample-bls12-381` uses by default.
const PIPELINE_MESSAGE: &[u8; 36] = b"g16 bls12-381 sample raw public in!!";

#[test]
fn test_pipeline_sample_verifies_under_blst() {
    let sample = SampleProof::for_message(PIPELINE_MESSAGE, 0);
    let vk = sample.compressed_vk();
    let proof = sample.compressed_proof();
    let public = raw_public_input_le(PIPELINE_MESSAGE);
    assert!(blst_groth16_verify(&vk, &proof, &[public]));

    let mut other = *PIPELINE_MESSAGE;
    other[0] ^= 1;
    assert!(!blst_groth16_verify(
        &vk,
        &proof,
        &[raw_public_input_le(&other)]
    ));

    // the scalar the circuit hashes to is the one blst verified against
    let ours = super::compressed::raw_public_input_scalar(PIPELINE_MESSAGE);
    assert_eq!(
        ark_ff::BigInteger::to_bytes_le(&ark_ff::PrimeField::into_bigint(ours)),
        public.to_vec()
    );
}

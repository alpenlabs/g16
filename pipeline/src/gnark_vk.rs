//! Conversion of a gnark-encoded BN254 Groth16 verifying key into arkworks types.
//!
//! SP1 ships its Groth16 verifying key (`sp1_verifier::GROTH16_VK_BYTES`) in gnark's
//! binary format. `sp1-verifier` can convert it to arkworks, but only to the arkworks
//! version it depends on. Converting here, with the arkworks types re-exported by
//! `g16ckt`, keeps `pipeline` on the same arkworks version as `g16gen`, which reads
//! the key back.
//!
//! The layout is the one written by gnark's `VerifyingKey.WriteTo` for BN254
//! (`backend/groth16/bn254/marshal.go`), with big-endian integers:
//!
//! | Field                             | Encoding                                 |
//! | --------------------------------- | ---------------------------------------- |
//! | `[α]₁`, `[β]₁`                    | compressed G1 point each                 |
//! | `[β]₂`, `[γ]₂`                    | compressed G2 point each                 |
//! | `[δ]₁`                            | compressed G1 point                      |
//! | `[δ]₂`                            | compressed G2 point                      |
//! | `K`                               | `u32` length, then compressed G1 points  |
//! | public and commitment committed   | `u32` number of lists                    |
//! | commitment keys                   | `u32` number of keys                     |
//!
//! `[β]₁` and `[δ]₁` are not part of an arkworks verifying key; they are decoded to
//! validate them, then dropped. Keys with Pedersen commitments are rejected, since the
//! g16 verifier circuit does not support them.

use anyhow::{Context, Result, anyhow, bail, ensure};
use g16ckt::ark::{
    Bn254, Fq, Fq2, G2Affine, VerifyingKey,
    ark_serialize::{CanonicalDeserialize, Valid},
    g1::G1Affine,
};

/// Size of a compressed G1 point: one base field element.
const G1_COMPRESSED_SIZE: usize = 32;
/// Size of a compressed G2 point: two base field elements.
const G2_COMPRESSED_SIZE: usize = 64;
/// Size of a big-endian base field element.
const FQ_SIZE: usize = 32;

/// The top two bits of a compressed point's first byte hold its flag
/// (gnark-crypto `ecc/bn254/marshal.go`).
const FLAG_MASK: u8 = 0b11 << 6;
const FLAG_SMALLEST_Y: u8 = 0b10 << 6;
const FLAG_LARGEST_Y: u8 = 0b11 << 6;
const FLAG_INFINITY: u8 = 0b01 << 6;

/// Parses a gnark-encoded BN254 Groth16 verifying key.
pub fn parse_verifying_key(bytes: &[u8]) -> Result<VerifyingKey<Bn254>> {
    let mut reader = Reader(bytes);

    let alpha_g1 = reader.g1().context("[α]₁")?;
    let _beta_g1 = reader.g1().context("[β]₁")?;
    let beta_g2 = reader.g2().context("[β]₂")?;
    let gamma_g2 = reader.g2().context("[γ]₂")?;
    let _delta_g1 = reader.g1().context("[δ]₁")?;
    let delta_g2 = reader.g2().context("[δ]₂")?;

    let k_len = reader.u32().context("length of K")?;
    let gamma_abc_g1 = (0..k_len)
        .map(|i| reader.g1().with_context(|| format!("K[{i}]")))
        .collect::<Result<Vec<_>>>()?;

    let committed_lists = reader.u32().context("public and commitment committed")?;
    ensure!(
        committed_lists == 0,
        "commitment-committed public inputs are not supported"
    );
    let commitment_keys = reader.u32().context("number of commitment keys")?;
    ensure!(
        commitment_keys == 0,
        "Pedersen commitment keys are not supported"
    );
    ensure!(
        reader.0.is_empty(),
        "{} unexpected trailing bytes",
        reader.0.len()
    );

    Ok(VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

/// Reads fields from the front of a byte slice.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| anyhow!("unexpected end of input"))?;
        self.0 = rest;
        Ok(*head)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    /// Reads a compressed G1 point: `x` as a big-endian field element.
    fn g1(&mut self) -> Result<G1Affine> {
        let point = match CompressedPoint::split(self.take::<G1_COMPRESSED_SIZE>()?)? {
            CompressedPoint::Infinity => G1Affine::identity(),
            CompressedPoint::Finite { x, largest_y } => {
                G1Affine::get_point_from_x_unchecked(fq_from_be_bytes(&x)?, largest_y)
                    .context("x is not on the curve")?
            }
        };
        check_subgroup(point)
    }

    /// Reads a compressed G2 point: `x.c1` then `x.c0`, each a big-endian field element.
    fn g2(&mut self) -> Result<G2Affine> {
        let point = match CompressedPoint::split(self.take::<G2_COMPRESSED_SIZE>()?)? {
            CompressedPoint::Infinity => G2Affine::identity(),
            CompressedPoint::Finite { x, largest_y } => {
                let (c1, c0) = x.split_at(FQ_SIZE);
                let x = Fq2::new(fq_from_be_bytes(c0)?, fq_from_be_bytes(c1)?);
                G2Affine::get_point_from_x_unchecked(x, largest_y)
                    .context("x is not on the curve")?
            }
        };
        check_subgroup(point)
    }
}

/// A compressed point with its flag bits separated from the `x` coordinate.
enum CompressedPoint<const N: usize> {
    Infinity,
    /// `largest_y` selects the `y` that is lexicographically larger than `-y`. gnark and
    /// arkworks order field elements the same way, comparing `c1` before `c0` in `Fq2`.
    Finite {
        x: [u8; N],
        largest_y: bool,
    },
}

impl<const N: usize> CompressedPoint<N> {
    fn split(mut bytes: [u8; N]) -> Result<Self> {
        let flag = bytes[0] & FLAG_MASK;
        bytes[0] &= !FLAG_MASK;
        match flag {
            FLAG_SMALLEST_Y | FLAG_LARGEST_Y => Ok(Self::Finite {
                x: bytes,
                largest_y: flag == FLAG_LARGEST_Y,
            }),
            FLAG_INFINITY => {
                ensure!(
                    bytes.iter().all(|&b| b == 0),
                    "point at infinity has a non-zero x"
                );
                Ok(Self::Infinity)
            }
            _ => bail!("not a compressed point"),
        }
    }
}

/// Parses a big-endian base field element, rejecting values not reduced modulo `p`.
fn fq_from_be_bytes(be: &[u8]) -> Result<Fq> {
    let mut le = be.to_vec();
    le.reverse();
    Fq::deserialize_compressed(&le[..])
        .map_err(|e| anyhow!("coordinate is not a canonical field element: {e}"))
}

fn check_subgroup<P: Valid>(point: P) -> Result<P> {
    point
        .check()
        .map_err(|e| anyhow!("point is not in the prime-order subgroup: {e}"))?;
    Ok(point)
}

#[cfg(test)]
mod tests {
    use g16ckt::ark::AffineRepr;
    use sp1_verifier::GROTH16_VK_BYTES;

    use super::*;

    /// Byte offset of the `u32` number of commitment keys: the last field of SP1's key.
    fn commitment_keys_offset() -> usize {
        GROTH16_VK_BYTES.len() - 4
    }

    #[test]
    fn parses_sp1_key() {
        let vk = parse_verifying_key(&GROTH16_VK_BYTES).expect("SP1 key parses");
        // SP1 v6 has 5 public inputs, plus the constant term.
        assert_eq!(vk.gamma_abc_g1.len(), 6);
    }

    #[test]
    fn flag_selects_y() {
        let vk = parse_verifying_key(&GROTH16_VK_BYTES).expect("SP1 key parses");

        // `[α]₁` is the first point; switch its flag between smallest and largest `y`.
        let mut bytes = GROTH16_VK_BYTES.to_vec();
        bytes[0] ^= FLAG_SMALLEST_Y ^ FLAG_LARGEST_Y;
        let flipped = parse_verifying_key(&bytes).expect("flipped key parses");

        assert_eq!(flipped.alpha_g1, -vk.alpha_g1);
        assert_eq!(flipped.alpha_g1.x(), vk.alpha_g1.x());
    }

    /// Parses `bytes`, expecting an error, and returns its full message chain.
    fn parse_error(bytes: &[u8]) -> String {
        let err = parse_verifying_key(bytes).expect_err("key is rejected");
        format!("{err:#}")
    }

    #[test]
    fn rejects_truncated_key() {
        let bytes = &GROTH16_VK_BYTES[..GROTH16_VK_BYTES.len() - 1];
        assert!(parse_error(bytes).contains("unexpected end of input"));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = GROTH16_VK_BYTES.to_vec();
        bytes.push(0);
        assert!(parse_error(&bytes).contains("unexpected trailing bytes"));
    }

    #[test]
    fn rejects_commitment_keys() {
        let mut bytes = GROTH16_VK_BYTES.to_vec();
        let offset = commitment_keys_offset();
        bytes[offset..].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_error(&bytes).contains("commitment keys are not supported"));
    }

    #[test]
    fn rejects_uncompressed_point() {
        let mut bytes = GROTH16_VK_BYTES.to_vec();
        bytes[0] &= !FLAG_MASK;
        assert!(parse_error(&bytes).contains("not a compressed point"));
    }
}

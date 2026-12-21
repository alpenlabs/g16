//! Regenerate only the public, test-only BLS12-381 measurement key.

use std::{fs, path::Path};

use ark_serialize::CanonicalSerialize;
use g16fixtures::measurement_verifying_key;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    measurement_verifying_key()?.serialize_compressed(&mut bytes)?;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("measurement.vk"), bytes)?;
    Ok(())
}

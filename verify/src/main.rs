mod manifest;

use std::{fs::File, io::Read, path::Path};

use anyhow::{Result, bail, ensure};
use ckt_fmtv5_types::v5::c::{ReaderV5c, verify_v5c_checksum};

#[monoio::main]
async fn main() {
    if let Err(e) = verify(&std::env::args().skip(1).collect::<Vec<_>>()).await {
        eprintln!("Verification failed: {e:#}");
        std::process::exit(1);
    }
    println!("Verified!");
}

async fn verify(args: &[String]) -> Result<()> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let (path, key, expected) = match args.as_slice() {
        ["--bn254", path, key] => (*path, *key, None),
        ["--allow-fixtures", "--expected-manifest", digest, path, key] => {
            (*path, *key, Some(blake3::Hash::from_hex(digest)?))
        }
        _ => bail!(
            "usage: verify <--allow-fixtures --expected-manifest HEX | --bn254> v5c.ckt vkey.bin"
        ),
    };
    let mut program = Vec::new();
    File::open(key)?.take(33).read_to_end(&mut program)?;
    ensure!(program.len() == 32, "expected a 32-byte program key");
    if let Some(expected) = expected {
        let path = Path::new(path);
        let mut bytes = Vec::new();
        File::open(path.with_file_name(manifest::NAME))?
            .take(4097)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 4096 && blake3::hash(&bytes) == expected,
            "unexpected manifest"
        );
        ensure!(
            bytes == manifest::checked(path, &program, None).await?,
            "manifest mismatch"
        );
    } else {
        let reader = ReaderV5c::open(path)?;
        ensure!(
            reader.header().primary_inputs == 1312 && reader.header().memo == program.as_slice(),
            "expected BN254 layout and matching program key"
        );
        drop(reader);
        ensure!(verify_v5c_checksum(path).await?, "v5c checksum mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckt_fmtv5_types::{
        GateType,
        v5::c::{GateV5c, WriterV5c},
    };
    use std::fs;

    #[monoio::test]
    async fn consent_and_an_independent_pin_are_required() {
        let dir = std::env::temp_dir().join(format!("g16-verify-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let circuit = dir.join("v5c.ckt");
        let key = dir.join("key.bin");
        let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../g16fixtures/fixtures/odd-popcount/vectors.json"
        ))
        .unwrap();
        let memo: [u8; 32] = serde_json::from_value(fixture["program_vk_hash"].clone()).unwrap();
        fs::write(&key, memo).unwrap();
        let mut writer = WriterV5c::new(&circuit, 1824, 1, memo).await.unwrap();
        writer
            .write_gate(GateV5c::new(2, 3, 1826), GateType::AND)
            .await
            .unwrap();
        writer.finalize(1827, vec![1826]).await.unwrap();
        let bytes = manifest::checked(&circuit, &memo, None).await.unwrap();
        fs::write(dir.join(manifest::NAME), &bytes).unwrap();
        let args = [
            "--allow-fixtures".into(),
            "--expected-manifest".into(),
            blake3::hash(&bytes).to_string(),
            circuit.display().to_string(),
            key.display().to_string(),
        ];
        verify(&args).await.unwrap();
        assert!(verify(&args[1..]).await.is_err());
        let bn = ["--bn254".into(), args[3].clone(), args[4].clone()];
        assert!(verify(&bn).await.is_err());
        fs::write(&key, [0; 32]).unwrap();
        assert!(verify(&args).await.is_err());
        fs::write(&key, memo).unwrap();
        fs::write(dir.join(manifest::NAME), b"{}").unwrap();
        assert!(verify(&args).await.is_err());
        let mut forged = args.clone();
        forged[2] = blake3::hash(b"{}").to_string();
        assert!(verify(&forged).await.is_err());

        // A valid checksum and in-range slot still allow a stale output.
        let other = dir.join("wrong.ckt");
        let mut writer = WriterV5c::new(&other, 1824, 1, memo).await.unwrap();
        writer
            .write_gate(GateV5c::new(2, 3, 1826), GateType::XOR)
            .await
            .unwrap();
        writer
            .write_gate(GateV5c::new(4, 5, 1827), GateType::AND)
            .await
            .unwrap();
        writer.finalize(1828, vec![1826]).await.unwrap();
        assert!(verify_v5c_checksum(&other).await.unwrap());
        let error = manifest::checked(&other, &memo, None).await.unwrap_err();
        assert!(error.to_string().contains("final verdict"));
        fs::remove_dir_all(dir).unwrap();
    }
}

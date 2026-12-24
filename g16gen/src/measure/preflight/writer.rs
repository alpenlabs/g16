//! Sequential u24 credits in emission order. Read the complete spool back
//! before starting a writer and check the digest again while consuming it.
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, Write},
    path::Path,
};

use ckt_fmtv5_types::{
    GateType,
    v5::a::{
        GateV5a, MAX_CREDITS,
        reader::{CircuitReaderV5a, verify_v5a_checksum},
    },
};
use g16ckt::WireId;
use serde_json::{Value, json};

use super::Result;
use crate::modes::translate::GateWriter;

const BATCH: usize = 131072;

#[derive(Debug)]
pub(in crate::measure) struct Spool {
    file: File,
    buf: Vec<u8>,
    hash: blake3::Hasher,
}

impl Spool {
    pub(super) fn new(path: &Path) -> Result<Self> {
        Ok(Self {
            file: File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)?,
            buf: Vec::with_capacity(3 * BATCH),
            hash: blake3::Hasher::new(),
        })
    }

    pub(in crate::measure) fn push(&mut self, credits: u32) {
        assert!(credits <= MAX_CREDITS, "24-bit gate credit limit");
        self.buf.extend_from_slice(&credits.to_le_bytes()[..3]);
        if self.buf.len() == 3 * BATCH {
            self.flush().expect("writing gate credits");
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.write_all(&self.buf)?;
        self.hash.update(&self.buf);
        self.buf.clear();
        Ok(())
    }

    pub(super) fn finish(mut self, gates: u64) -> Result<(File, blake3::Hash)> {
        self.flush()?;
        self.file.sync_all()?;
        self.file.rewind()?;
        let digest = self.hash.finalize();
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut self.file)?;
        if self.file.metadata()?.len() != gates.checked_mul(3).ok_or("credit size overflow")?
            || hash.finalize() != digest
        {
            return Err("invalid credit spool".into());
        }
        self.file.rewind()?;
        Ok((self.file, digest))
    }
}

pub(in crate::measure) struct Writer {
    credits: BufReader<File>,
    hash: blake3::Hasher,
    writer: GateWriter,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer").finish_non_exhaustive()
    }
}

impl Writer {
    pub(super) fn new(
        path: &Path,
        credits: File,
        primary: u64,
        output: WireId,
        memo: [u8; 32],
    ) -> Result<Self> {
        let partial = path.with_extension("ckt.partial");
        File::create_new(&partial)?;
        let writer = GateWriter::new(partial, primary, vec![output], memo);
        Ok(Self {
            credits: BufReader::with_capacity(3 * BATCH, credits),
            hash: blake3::Hasher::new(),
            writer,
        })
    }

    pub(in crate::measure) fn push(
        &mut self,
        gate_type: GateType,
        a: WireId,
        b: WireId,
        out: WireId,
    ) {
        let mut raw = [0; 4];
        self.credits
            .read_exact(&mut raw[..3])
            .expect("missing gate credit");
        self.hash.update(&raw[..3]);
        self.writer.push(GateV5a {
            gate_type,
            in1: a.0 as u64,
            in2: b.0 as u64,
            out: out.0 as u64,
            credits: u32::from_le_bytes(raw),
        });
    }

    pub(super) async fn finish(
        mut self,
        digest: blake3::Hash,
        path: &Path,
        report: &Value,
        memo: [u8; 32],
    ) -> Result<()> {
        if self.credits.read(&mut [0; 1])? != 0 || self.hash.finalize() != digest {
            return Err("changed or leftover credits".into());
        }
        self.writer.finish();
        let partial = path.with_extension("ckt.partial");
        if !verify_v5a_checksum(&partial).await? {
            return Err("v5a checksum mismatch".into());
        }
        let reader = CircuitReaderV5a::open(&partial)?;
        let header = reader.header();
        if header.memo != memo
            || report["primary_inputs"] != header.primary_inputs
            || report["and_gates"] != header.and_gates
            || report["xor_gates"] != header.xor_gates
            || report["output_ids"] != json!(reader.outputs())
        {
            return Err("v5a header or outputs changed".into());
        }
        drop(reader);
        // Publish only a complete, verified file and never replace an existing path.
        fs::hard_link(&partial, path)?;
        fs::remove_file(partial)?;
        Ok(())
    }
}

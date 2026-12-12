use std::{
    fs::OpenOptions,
    io::{BufReader, BufWriter, Read, Write},
};

use g16ckt::WireId;
use memmap2::Mmap;

const FANOUT_FILE: &str = "fanout.cache";
const OUTPUT_WIRES_FILE: &str = "outputs.cache";

/// Per-wire credits, computed in memory or mapped from the cache file.
pub enum Credits {
    Owned(Vec<u32>),
    /// Little-endian `u32`s; the cache can exceed RAM, and is read in wire order.
    Mapped(Mmap),
}

impl std::ops::Deref for Credits {
    type Target = [u32];

    fn deref(&self) -> &[u32] {
        match self {
            Credits::Owned(v) => v,
            Credits::Mapped(m) => {
                // SAFETY: the mapping is page aligned and read-only; every 4 bytes are a
                // little-endian u32 written by `save_fanout`, and this target is little-endian.
                unsafe { std::slice::from_raw_parts(m.as_ptr().cast(), m.len() / 4) }
            }
        }
    }
}

/// Try to load cached fanout and output wires from files
pub fn try_load_cache() -> Option<(Credits, Vec<WireId>)> {
    let fanout = load_fanout()?;
    let output_wires = load_output_wires()?;
    Some((fanout, output_wires))
}

/// Map the fanout cache file
fn load_fanout() -> Option<Credits> {
    assert!(cfg!(target_endian = "little"));
    let file = OpenOptions::new().read(true).open(FANOUT_FILE).ok()?;
    // SAFETY: the cache is not modified while g16gen runs.
    let map = unsafe { Mmap::map(&file) }.ok()?;
    map.advise(memmap2::Advice::Sequential).ok()?;
    Some(Credits::Mapped(map))
}

/// Load output wires from cache file
fn load_output_wires() -> Option<Vec<WireId>> {
    let file = OpenOptions::new().read(true).open(OUTPUT_WIRES_FILE).ok()?;
    let mut reader = BufReader::new(file);
    let mut output_wires = Vec::new();

    loop {
        let mut buf = [0u8; 8];
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        output_wires.push(WireId(usize::from_le_bytes(buf)));
    }

    Some(output_wires)
}

/// Save fanout to cache file
pub fn save_fanout(fanout: &[u32]) -> std::io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(FANOUT_FILE)?;

    let mut writer = BufWriter::new(file);
    for fanout in fanout {
        writer.write_all(&fanout.to_le_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

/// Save output wires to cache file
pub fn save_output_wires(output_wires: &[WireId]) -> std::io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(OUTPUT_WIRES_FILE)?;

    let mut writer = BufWriter::new(file);
    for output_wire in output_wires {
        writer.write_all(&output_wire.0.to_le_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

/// Save both credits and output wires to cache files
pub fn save_cache(credits: &[u32], output_wires: &[WireId]) -> std::io::Result<()> {
    save_fanout(credits)?;
    save_output_wires(output_wires)?;
    Ok(())
}

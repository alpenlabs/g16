mod config;
mod proof;
mod run_dir;
mod sample;
mod steps;

use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use run_dir::{RunDir, StepTiming, cleanup_intermediates, update_latest_symlink, write_summary};
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Generate a v5c boolean circuit from a 32-byte SP1 program vkey hash.
    Gen {
        /// Path to a binary file containing the 32-byte SP1 program vkey hash
        /// (the raw output of `sp1_sdk::HashableKey::bytes32_raw()`).
        #[arg(long)]
        vkey: PathBuf,
        /// Parent directory under which a timestamped run dir is created.
        #[arg(long, env = "G16_PIPELINE_RUNS", default_value = "pipeline-runs")]
        runs_dir: PathBuf,
        /// Keep the v5a `g16.ckt` intermediate after success (default: delete it).
        #[arg(long)]
        keep_intermediate: bool,
    },
    /// Generate a v5c BLS12-381 Groth16 verifier circuit from a verifying key.
    #[command(name = "gen-bls12-381")]
    GenBls12_381 {
        /// arkworks-compressed `VerifyingKey<Bls12_381>`. With `--public-input raw-message`
        /// it has exactly one public input, `BLAKE3(raw_public_input)`.
        #[arg(long)]
        vk: PathBuf,
        /// How the circuit receives the public inputs.
        #[arg(long, value_enum, default_value_t = config::Bls12PublicInput::RawMessage)]
        public_input: config::Bls12PublicInput,
        #[arg(long, env = "G16_PIPELINE_RUNS", default_value = "pipeline-runs")]
        runs_dir: PathBuf,
        #[arg(long)]
        keep_intermediate: bool,
    },
    /// Write a sample BLS12-381 verifying key and proof for `gen-bls12-381`.
    #[command(name = "sample-bls12-381")]
    SampleBls12_381 {
        /// Output directory for `vk.bin` and `run_time.json`.
        #[arg(long)]
        out: PathBuf,
        /// 36-byte raw public input as hex; defaults to a fixed message.
        #[arg(long)]
        message: Option<String>,
        #[arg(long, default_value_t = 0)]
        seed: u64,
    },
    /// Write a sample BLS12-381 proof with the public inputs of an SP1 v6 counterproof.
    #[command(name = "sample-sp1-bls12-381")]
    SampleSp1Bls12_381 {
        /// Output directory.
        #[arg(long)]
        out: PathBuf,
        /// 32-byte SP1 program vkey hash as hex (big-endian, as `bytes32_raw()` returns it).
        #[arg(
            long,
            default_value = "005ae10e39b1cf1d3bcd4e459711d8590cb075bc5d450cd23a97ec86fa3e550a"
        )]
        sp1_vkey_hash: String,
        /// 32-byte x-only operator public key as hex, the first part of the raw public input.
        #[arg(
            long,
            default_value = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )]
        operator_pubkey: String,
        /// Game index, the last 4 bytes of the raw public input (little-endian).
        #[arg(long, default_value_t = 2)]
        game_idx: u32,
        #[arg(long, default_value_t = 0)]
        seed: u64,
    },
}

#[monoio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Gen {
            vkey,
            runs_dir,
            keep_intermediate,
        } => run_gen(Target::Sp1(vkey), runs_dir, keep_intermediate).await,
        Cmd::GenBls12_381 {
            vk,
            public_input,
            runs_dir,
            keep_intermediate,
        } => {
            run_gen(
                Target::Bls12_381(vk, public_input),
                runs_dir,
                keep_intermediate,
            )
            .await
        }
        Cmd::SampleBls12_381 { out, message, seed } => {
            sample::write_bls12_381_sample(&out, message.as_deref(), seed)
        }
        Cmd::SampleSp1Bls12_381 {
            out,
            sp1_vkey_hash,
            operator_pubkey,
            game_idx,
            seed,
        } => {
            sample::write_sp1_shaped_sample(&out, &sp1_vkey_hash, &operator_pubkey, game_idx, seed)
        }
    };

    if let Err(e) = result {
        error!("{e:#}");
        std::process::exit(1);
    }
}

/// What the circuit verifies, and the file it is derived from.
enum Target {
    /// SP1 v6 Groth16 over BN254, from a 32-byte program vkey hash
    Sp1(PathBuf),
    /// Groth16 over BLS12-381, from an arkworks-compressed verifying key
    Bls12_381(PathBuf, config::Bls12PublicInput),
}

impl Target {
    fn path(&self) -> &Path {
        match self {
            Target::Sp1(p) | Target::Bls12_381(p, _) => p,
        }
    }

    fn write_compile_time_json(&self, out: &Path) -> Result<()> {
        match self {
            Target::Sp1(path) => {
                let compile = proof::load_from_vkey_file(path)?;
                config::write_compile_time_json(out, &compile)
            }
            Target::Bls12_381(path, public_input) => {
                let vk = fs::read(path).with_context(|| format!("failed to read {:?}", path))?;
                config::write_bls12_381_compile_time_json(out, &vk, *public_input)
            }
        }
    }
}

async fn run_gen(target: Target, runs_dir: PathBuf, keep_intermediate: bool) -> Result<()> {
    let total_start = Instant::now();

    let source_path = fs::canonicalize(target.path())
        .with_context(|| format!("failed to resolve {:?}", target.path()))?;
    let source_label = source_path.display().to_string();

    fs::create_dir_all(&runs_dir)
        .with_context(|| format!("failed to create --runs-dir {:?}", runs_dir))?;
    let runs_dir = fs::canonicalize(&runs_dir)
        .with_context(|| format!("failed to resolve --runs-dir {:?}", runs_dir))?;

    let run = RunDir::create(&runs_dir)?;
    info!(run_dir = ?run.root, "created run directory");

    let mut timings: Vec<StepTiming> = Vec::new();

    let success = match drive_gen(&target, &run, &mut timings).await {
        Ok(()) => true,
        Err(e) => {
            error!(error = %e, "pipeline failed");
            let _ = write_summary(&run, &source_label, &timings, total_start.elapsed(), false);
            return Err(e);
        }
    };

    cleanup_intermediates(&run, keep_intermediate)?;
    write_summary(
        &run,
        &source_label,
        &timings,
        total_start.elapsed(),
        success,
    )?;
    update_latest_symlink(&runs_dir, &run)?;

    info!(v5c = ?run.v5c_ckt(), "pipeline completed");
    Ok(())
}

async fn drive_gen(target: &Target, run: &RunDir, timings: &mut Vec<StepTiming>) -> Result<()> {
    let t = Instant::now();
    target.write_compile_time_json(&run.compile_time_json())?;
    timings.push(StepTiming {
        name: "synth-config",
        duration: t.elapsed(),
    });

    let t = Instant::now();
    info!("step 1/3: g16gen generate");
    steps::run_g16gen("generate", &run.compile_time_json(), &run.root)?;
    if !run.v5a_ckt().exists() {
        bail!("g16gen generated no v5a at {:?}", run.v5a_ckt());
    }
    timings.push(StepTiming {
        name: "g16gen-generate",
        duration: t.elapsed(),
    });

    let t = Instant::now();
    info!("step 2/3: verify");
    match steps::verify(&run.v5a_ckt()).await {
        Ok(true) => {
            timings.push(StepTiming {
                name: "verify",
                duration: t.elapsed(),
            });
        }
        Ok(false) => {
            bail!("verification failed for {:?}", run.v5a_ckt());
        }
        Err(_) => {
            bail!(
                "verification could not be completed for {:?}",
                run.v5a_ckt()
            );
        }
    }

    let t = Instant::now();
    info!("step 3/3: ckt-lvl prealloc");
    steps::prealloc_v5c(&run.v5a_ckt(), &run.v5c_ckt()).await?;
    timings.push(StepTiming {
        name: "ckt-lvl-prealloc",
        duration: t.elapsed(),
    });

    Ok(())
}

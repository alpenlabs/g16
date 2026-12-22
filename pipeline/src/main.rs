mod config;
#[path = "../../verify/src/manifest.rs"]
mod manifest;
mod proof;
mod run_dir;
mod steps;

use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use run_dir::{RunDir, StepTiming, cleanup_intermediates, update_latest_symlink, write_summary};
use serde_json::Value;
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
        /// Original gnark wrapper VK, separate from the program key.
        #[arg(long, required_unless_present = "bn254", conflicts_with = "bn254")]
        groth16_vk: Option<PathBuf>,
        /// 32-byte recursion VK root.
        #[arg(long, required_unless_present = "bn254", conflicts_with = "bn254")]
        vk_root: Option<PathBuf>,
        /// Consent to the pinned development-only SP1 fixture.
        #[arg(long, conflicts_with = "bn254")]
        allow_fixtures: bool,
        /// Use the original BN254 path and SP1 v6 parameters.
        #[arg(long)]
        bn254: bool,
        /// Parent directory under which a timestamped run dir is created.
        #[arg(long, env = "G16_PIPELINE_RUNS", default_value = "pipeline-runs")]
        runs_dir: PathBuf,
        /// Keep the v5a `g16.ckt` intermediate after success (default: delete it).
        #[arg(long)]
        keep_intermediate: bool,
    },
}

#[monoio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Gen {
            vkey,
            groth16_vk,
            vk_root,
            allow_fixtures,
            bn254,
            runs_dir,
            keep_intermediate,
        } => {
            if bn254 || allow_fixtures {
                run_gen(vkey, groth16_vk.zip(vk_root), runs_dir, keep_intermediate).await
            } else {
                Err(anyhow::anyhow!(
                    "BLS development parameters require --allow-fixtures"
                ))
            }
        }
    };

    if let Err(e) = result {
        error!("{e:#}");
        std::process::exit(1);
    }
}

async fn run_gen(
    vkey_path: PathBuf,
    keys: Option<(PathBuf, PathBuf)>,
    runs_dir: PathBuf,
    keep_intermediate: bool,
) -> Result<()> {
    let total_start = Instant::now();

    let vkey_path = fs::canonicalize(&vkey_path)
        .with_context(|| format!("failed to resolve --vkey {:?}", vkey_path))?;
    let source_label = vkey_path.display().to_string();

    fs::create_dir_all(&runs_dir)
        .with_context(|| format!("failed to create --runs-dir {:?}", runs_dir))?;
    let runs_dir = fs::canonicalize(&runs_dir)
        .with_context(|| format!("failed to resolve --runs-dir {:?}", runs_dir))?;

    let run = RunDir::create(&runs_dir)?;
    info!(run_dir = ?run.root, "created run directory");

    let mut timings: Vec<StepTiming> = Vec::new();

    let success = match drive_gen(&vkey_path, keys, &run, &mut timings).await {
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

async fn drive_gen(
    vkey_path: &Path,
    keys: Option<(PathBuf, PathBuf)>,
    run: &RunDir,
    timings: &mut Vec<StepTiming>,
) -> Result<()> {
    let t = Instant::now();
    ensure!(
        vkey_path.metadata()?.len() == 32,
        "expected a 32-byte program VK hash"
    );
    let program = fs::read(vkey_path)?;
    let bin = steps::build_g16gen()?;
    if let Some((key, root)) = &keys {
        let key = fs::canonicalize(key)?;
        let root = fs::canonicalize(root)?;
        steps::run_g16gen(
            &bin,
            &run.root,
            &[
                "sp1-config",
                "--allow-fixtures",
                vkey_path.to_str().context("invalid program key path")?,
                key.to_str().context("invalid wrapper key path")?,
                root.to_str().context("invalid VK root path")?,
            ],
            None,
        )?;
    } else {
        let compile = proof::load_from_vkey_file(vkey_path)?;
        config::write_compile_time_json(&run.compile_time_json(), &compile)?;
    }
    timings.push(StepTiming {
        name: "synth-config",
        duration: t.elapsed(),
    });

    let t = Instant::now();
    info!("step 1/3: g16gen generate");
    let report = if keys.is_some() {
        let config = fs::read(run.compile_time_json())?;
        ensure!(
            blake3::hash(&config).to_string() == manifest::CONFIG,
            "unrecognized fixture config"
        );
        steps::run_g16gen(
            &bin,
            &run.root,
            &[
                "measure",
                "--counts-only",
                "bls12-381-sp1",
                "--allow-fixtures",
            ],
            Some("counts.json"),
        )?;
        let counts: Value = serde_json::from_slice(&fs::read(run.root.join("counts.json"))?)?;
        let generator = blake3::Hasher::new()
            .update_reader(fs::File::open(&bin)?)?
            .finalize();
        ensure!(
            counts["generator_blake3"] == generator.to_string(),
            "generator changed during sizing"
        );
        steps::run_g16gen(
            &bin,
            &run.root,
            &[
                "generate",
                "--allow-fixtures",
                "compile_time.json",
                "counts.json",
            ],
            Some("preflight.json"),
        )?;
        let report: Value = serde_json::from_slice(&fs::read(run.root.join("preflight.json"))?)?;
        ensure!(
            config == fs::read(run.compile_time_json())?,
            "config changed during generation"
        );
        steps::check_preflight(&run.v5a_ckt(), &counts, &report, &program)?;
        Some(report)
    } else {
        steps::run_g16gen(
            &bin,
            &run.root,
            &["generate", "--bn254", "compile_time.json"],
            None,
        )?;
        None
    };
    timings.push(StepTiming {
        name: "g16gen-generate",
        duration: t.elapsed(),
    });

    let t = Instant::now();
    info!("step 2/3: verify");
    steps::verify(&run.v5a_ckt()).await?;
    timings.push(StepTiming {
        name: "verify",
        duration: t.elapsed(),
    });

    let t = Instant::now();
    info!("step 3/3: ckt-lvl prealloc");
    let partial = run.root.join("v5c.ckt.partial");
    steps::prealloc_v5c(&run.v5a_ckt(), &partial).await?;
    timings.push(StepTiming {
        name: "ckt-lvl-prealloc",
        duration: t.elapsed(),
    });

    if let Some(report) = report {
        let t = Instant::now();
        let bytes = manifest::checked(&partial, &program, Some(&report)).await?;
        fs::write(run.root.join(manifest::NAME), &bytes)?;
        info!(manifest_blake3 = %blake3::hash(&bytes), "verified v5c");
        timings.push(StepTiming {
            name: "verify-v5c",
            duration: t.elapsed(),
        });
    }
    fs::rename(partial, run.v5c_ckt())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bn254_is_explicit_and_cannot_mix_with_fixture_keys() {
        let args = ["g16-pipeline", "gen", "--vkey", "vk.bin"];
        let parse = |more: &[&str]| Cli::try_parse_from(args.iter().chain(more));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--allow-fixtures"]).is_err());
        assert!(parse(&["--bn254", "--allow-fixtures"]).is_err());
        assert!(parse(&["--bn254", "--vk-root", "root"]).is_err());
        assert!(parse(&["--bn254"]).is_ok());
        assert!(
            parse(&[
                "--groth16-vk",
                "key",
                "--vk-root",
                "root",
                "--allow-fixtures"
            ])
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[monoio::test]
    async fn failure_preserves_the_last_good_run() {
        let dir = std::env::temp_dir().join(format!("g16-latest-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("previous")).unwrap();
        std::os::unix::fs::symlink("previous", dir.join("latest")).unwrap();
        let program = dir.join("vkey");
        fs::write(&program, [0; 31]).unwrap();
        assert!(
            run_gen(
                program,
                Some(("missing".into(), "missing".into())),
                dir.clone(),
                false
            )
            .await
            .is_err()
        );
        assert_eq!(
            fs::read_link(dir.join("latest")).unwrap(),
            Path::new("previous")
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

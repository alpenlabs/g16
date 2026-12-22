use std::{
    fs::File,
    io::{Read, Write},
    path::PathBuf,
};

use g16ckt::{WireId, circuit::CircuitInput, gadgets::groth16::Groth16VerifyCompressedRawInput};
use tracing::info;

mod cache;
mod circuit_args;
mod measure;
mod modes;
mod passes;

use cache::{save_cache, try_load_cache};
use passes::{
    credits::run_credits_pass, input_bits::write_input_bits, translation::run_translation_pass,
};

use crate::circuit_args::{CompileTimeData, RunTimeData};

#[derive(Debug)]
enum Command {
    Generate {
        conf: PathBuf,
    },
    WriteInputBits {
        conf: PathBuf,
    },
    Sp1 {
        compile: Option<PathBuf>,
        counts: PathBuf,
    },
    Sp1Inputs(PathBuf),
    Sp1Config(Vec<PathBuf>),
    Measure {
        target: String,
        exact: bool,
        allow_fixtures: bool,
    },
    Help,
}

fn parse_args() -> Command {
    let args: Vec<String> = std::env::args().collect();

    let rest: Vec<&str> = args[1..].iter().map(String::as_str).collect();
    match rest.as_slice() {
        ["sp1-config", "--allow-fixtures", paths @ ..] if matches!(paths.len(), 3 | 5) => {
            return Command::Sp1Config(paths.iter().map(PathBuf::from).collect());
        }
        ["generate", "--bn254", path] => return Command::Generate { conf: path.into() },
        ["write-input-bits", "--bn254", path] => {
            return Command::WriteInputBits { conf: path.into() };
        }
        ["write-input-bits", "--allow-fixtures", runtime]
        | [
            "write-input-bits",
            "--bls12-381",
            "--allow-fixtures",
            runtime,
        ] => return Command::Sp1Inputs(PathBuf::from(runtime)),
        ["generate", "--allow-fixtures", compile, counts]
        | [
            "generate",
            "--bls12-381",
            "--allow-fixtures",
            compile,
            counts,
        ] => {
            return Command::Sp1 {
                compile: Some(PathBuf::from(compile)),
                counts: PathBuf::from(counts),
            };
        }
        [
            "measure",
            "--exact",
            measure::SP1,
            "--allow-fixtures",
            counts,
        ] => {
            return Command::Sp1 {
                compile: None,
                counts: PathBuf::from(counts),
            };
        }
        ["write-input-bits" | "generate" | "sp1-config", ..] => {
            eprintln!(
                "Expected BLS --allow-fixtures and input paths or explicit --bn254. See g16gen help."
            );
            std::process::exit(2);
        }
        _ => (),
    }
    if args.get(1).is_some_and(|cmd| cmd == "measure") {
        if let [_, _, flag, target, options @ ..] = args.as_slice()
            && matches!(flag.as_str(), "--counts-only" | "--exact")
        {
            let target = target.trim();
            let allow_fixtures = matches!(options, [opt] if opt == "--allow-fixtures");
            if !target.is_empty()
                && !target.starts_with('-')
                && (options.is_empty() || (target == measure::SP1 && allow_fixtures))
            {
                return Command::Measure {
                    target: target.to_owned(),
                    exact: flag == "--exact",
                    allow_fixtures,
                };
            }
        }
        eprintln!("Usage: g16gen measure <--counts-only|--exact> <primitive|compile_time.json>");
        eprintln!("       g16gen measure --counts-only bls12-381-sp1 --allow-fixtures");
        std::process::exit(2);
    }

    Command::Help
}

// Preserve the original wrapper key for the trust check. Optional SDK inputs
// are verified before exporting the compressed runtime representation.
fn export_config(paths: &[PathBuf]) -> Result<(), Box<dyn std::error::Error>> {
    let read = |path: &PathBuf, size: usize| -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(size as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let params = circuit_args::bls12_381::CompileTimeData::from_gnark(
        &read(&paths[1], 732)?,
        &read(&paths[0], 32)?,
        &read(&paths[2], 32)?,
        true,
    )?;
    let runtime = if paths.len() == 5 {
        Some(
            params
                .import(&read(&paths[3], 484)?, &read(&paths[4], 36)?)?
                .to_json()?,
        )
    } else {
        None
    };
    File::create_new("compile_time.json")?.write_all(&params.to_json()?)?;
    if let Some(runtime) = runtime {
        File::create_new("run_time.json")?.write_all(&runtime)?;
    }
    Ok(())
}

fn print_help() {
    println!("g16gen - Groth16 Boolean Circuit Generator");
    println!();
    println!("Generates boolean gate-level circuits encoding a Groth16 proof verifier.");
    println!();
    println!("USAGE:");
    println!("    g16gen <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!(
        "    sp1-config --allow-fixtures PROGRAM KEY ROOT [PROOF VALUES]  Export checked BLS config files"
    );
    println!("    write-input-bits --allow-fixtures RUNTIME   Extract BLS proof input bits");
    println!("    generate --allow-fixtures COMPILE COUNTS    Check capacity and write g16.ckt");
    println!(
        "    measure --counts-only <primitive|compile_time.json>    Count gates and IDs without writing a circuit"
    );
    println!(
        "    measure --exact <primitive|compile_time.json>          Replay fanout and scratch use (4 bytes per ID)"
    );
    println!("    help                   Print this help message");
    println!();
    println!("EXAMPLES:");
    println!("    g16gen measure --exact bn254-fq-double");
    println!("    g16gen measure --counts-only bls12-381-fq-mul");
    println!("    g16gen measure --counts-only bls12-381-sp1 --allow-fixtures > counts.json");
    println!("    g16gen measure --exact bls12-381-sp1 --allow-fixtures counts.json");
    println!("    g16gen generate --allow-fixtures compile_time.json counts.json");
    println!("    g16gen write-input-bits --allow-fixtures run_time.json");
    println!(
        "    g16gen generate --bn254 example_config/compile_time.json             # Generate verifier circuit sp1 groth16 verifier"
    );
    println!(
        "    g16gen write-input-bits --bn254 example_config/run_time.json     # Extract input bits for a specific proof"
    );
}

async fn run_generate(conf: PathBuf) {
    let parsed_data = CompileTimeData::parse(conf).expect("expect data is parsed");
    let inputs = parsed_data.into_compiletime_input();

    let input_wires = inputs.allocate(|| WireId(0)); // Dummy wire generator
    let primary_input_count = Groth16VerifyCompressedRawInput::collect_wire_ids(&input_wires).len();
    println!("Primary input count: {}", primary_input_count);

    // Try to load credits and output wires from cache, or compute them
    let (credits, output_wires) = if let Some((credits, output_wires)) = try_load_cache() {
        info!("Loaded credits and output wires from cache");
        (credits, output_wires)
    } else {
        info!("Running credits pass...");
        let (credits, output_wires) = run_credits_pass(&inputs, primary_input_count);

        if let Err(e) = save_cache(&credits, &output_wires) {
            eprintln!("Warning: Failed to save cache: {}", e);
        } else {
            info!("Saved credits and output wires to cache");
        }

        (credits, output_wires)
    };

    // Run translation pass
    info!("Running translation pass...");
    run_translation_pass(&inputs, primary_input_count, credits, output_wires).await;
    info!("Circuit generation complete!");
}

async fn run_write_input_bits(conf: PathBuf) {
    let parsed_data = RunTimeData::parse(conf).expect("expect data is parsed");
    let inputs = parsed_data.into_runtime_input();

    let input_wires = inputs.allocate(|| WireId(0)); // Dummy wire generator
    let primary_input_count = Groth16VerifyCompressedRawInput::collect_wire_ids(&input_wires).len();
    println!("Primary input count: {}", primary_input_count);

    info!("Writing input bits to file...");
    if let Err(e) = write_input_bits(&inputs) {
        eprintln!("Error writing input bits: {}", e);
        std::process::exit(1);
    }
    info!("Input bits written successfully!");
}

#[monoio::main]
async fn main() {
    let command = parse_args();
    if !matches!(command, Command::Measure { .. } | Command::Sp1 { .. }) {
        tracing_subscriber::fmt::init();
    }

    match command {
        Command::Generate { conf } => {
            info!("Running generate command with config on path {:?}", conf);
            run_generate(conf).await;
        }
        Command::WriteInputBits { conf } => {
            info!("Running write-input-bits command config on path {:?}", conf);
            run_write_input_bits(conf).await;
        }
        Command::Measure {
            target,
            exact,
            allow_fixtures,
        } => match measure::run(&target, exact, allow_fixtures) {
            Ok(report) => println!("{report}"),
            Err(error) => {
                eprintln!("Cannot measure {target}: {error}");
                std::process::exit(1);
            }
        },
        Command::Sp1 { compile, counts } => {
            match measure::preflight::run(compile.as_deref(), &counts).await {
                Ok(report) => println!("{report}"),
                Err(error) => {
                    eprintln!("SP1 preflight failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        Command::Sp1Config(paths) => {
            if let Err(error) = export_config(&paths) {
                eprintln!("SP1 config failed: {error}");
                std::process::exit(1);
            }
        }
        Command::Sp1Inputs(path) => {
            let result = std::fs::File::open(path)
                .map_err(Into::into)
                .and_then(circuit_args::bls12_381::RunTimeData::from_json)
                .and_then(|input| {
                    passes::input_bits::write_bits(&input.to_bits()).map_err(Into::into)
                });
            if let Err(error) = result {
                eprintln!("SP1 inputs failed: {error}");
                std::process::exit(1);
            }
        }
        Command::Help => {
            print_help();
        }
    }
}

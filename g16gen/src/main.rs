use std::{io::Write, path::PathBuf, process::ExitCode};

use ckt_fmtv6::DEFAULT_ZSTD_LEVEL;
use g16ckt::{WireId, circuit::CircuitInput, gadgets::groth16::Groth16VerifyCompressedRawInput};
use tracing::info;

mod cache;
mod circuit_args;
mod passes;

use cache::{save_cache, try_load_cache};
use passes::{
    credits::run_credits_pass, direct_v6::run_direct_v6_pass, input_bits::write_input_bits,
    translation::run_translation_pass,
};

use crate::circuit_args::{CompileTimeData, RunTimeData};

const DEFAULT_V6_OUTPUT_FILE: &str = "g16.v6";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Generate {
        conf: PathBuf,
    },
    GenerateV6 {
        conf: PathBuf,
        out: PathBuf,
        zstd_level: i32,
        enable_gadgets: bool,
    },
    WriteInputBits {
        conf: PathBuf,
    },
    Help,
    UsageError(String),
}

fn parse_args_from<I>(args: I) -> Command
where
    I: IntoIterator<Item = String>,
{
    let args: Vec<String> = args.into_iter().collect();
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        return Command::UsageError(
            "Missing command; expected: g16gen <COMMAND> [OPTIONS]".to_string(),
        );
    };

    match cmd {
        "help" | "--help" | "-h" => Command::Help,
        "generate" => {
            if args.len() != 3 {
                return Command::UsageError(
                    "Unexpected count of arguments; expected: g16gen generate <path_to_compile_time_config>"
                        .to_string(),
                );
            }
            Command::Generate {
                conf: PathBuf::from(args[2].trim()),
            }
        }
        "write-input-bits" => {
            if args.len() != 3 {
                return Command::UsageError(
                    "Unexpected count of arguments; expected: g16gen write-input-bits <path_to_run_time_config>"
                        .to_string(),
                );
            }
            Command::WriteInputBits {
                conf: PathBuf::from(args[2].trim()),
            }
        }
        "generate-v6" => match parse_generate_v6_args(&args[2..]) {
            Ok(cmd) => cmd,
            Err(msg) => Command::UsageError(msg),
        },
        other => Command::UsageError(format!("Unknown command: {other}")),
    }
}

fn parse_generate_v6_args(rest: &[String]) -> Result<Command, String> {
    let mut conf: Option<PathBuf> = None;
    let mut out = PathBuf::from(DEFAULT_V6_OUTPUT_FILE);
    let mut zstd_level = DEFAULT_ZSTD_LEVEL;
    let mut enable_gadgets = true;

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        } else if arg == "--no-gadgets" {
            enable_gadgets = false;
            i += 1;
        } else if arg == "--out" {
            let Some(val) = rest.get(i + 1) else {
                return Err("Missing value for --out".to_string());
            };
            out = PathBuf::from(val.trim());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out = PathBuf::from(val.trim());
            i += 1;
        } else if arg == "--zstd-level" {
            let Some(val) = rest.get(i + 1) else {
                return Err("Missing value for --zstd-level".to_string());
            };
            zstd_level = val
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("Invalid --zstd-level '{val}': {e}"))?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--zstd-level=") {
            zstd_level = val
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("Invalid --zstd-level '{val}': {e}"))?;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("Unknown option for generate-v6: {arg}"));
        } else if conf.is_none() {
            conf = Some(PathBuf::from(arg.trim()));
            i += 1;
        } else {
            return Err(format!("Unexpected positional argument: {arg}"));
        }
    }

    let Some(conf) = conf else {
        return Err(
            "Missing config path; expected: g16gen generate-v6 <path_to_compile_time_config> [--out <path>] [--zstd-level <N>]"
                .to_string(),
        );
    };

    Ok(Command::GenerateV6 {
        conf,
        out,
        zstd_level,
        enable_gadgets,
    })
}

fn parse_args() -> Command {
    parse_args_from(std::env::args())
}

fn write_help(w: &mut impl Write) {
    let _ = writeln!(w, "g16gen - Groth16 Boolean Circuit Generator");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "Generates boolean gate-level circuits encoding a Groth16 proof verifier."
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "USAGE:");
    let _ = writeln!(w, "    g16gen <COMMAND> [OPTIONS]");
    let _ = writeln!(w);
    let _ = writeln!(w, "COMMANDS:");
    let _ = writeln!(
        w,
        "    generate <compile_time_config>                 Generate v5a circuit file encoding Groth16 verifier"
    );
    let _ = writeln!(
        w,
        "    generate-v6 <compile_time_config> [--out <path>] [--zstd-level <N>] [--no-gadgets]"
    );
    let _ = writeln!(
        w,
        "                                                   Stream directly to CKT v6 (CKT6) without v5a or fanout.cache"
    );
    let _ = writeln!(
        w,
        "    write-input-bits <run_time_config>             Extract boolean input bits for a specific Groth16 proof"
    );
    let _ = writeln!(
        w,
        "                                                   (outputs bits to inputs.txt)"
    );
    let _ = writeln!(
        w,
        "    help                                           Print this help message"
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "EXAMPLES:");
    let _ = writeln!(
        w,
        "    g16gen generate example_config/compile_time.json             # Generate v5a verifier circuit"
    );
    let _ = writeln!(
        w,
        "    g16gen generate-v6 example_config/compile_time.json --out g16.v6 --zstd-level 3"
    );
    let _ = writeln!(
        w,
        "    g16gen write-input-bits example_config/run_time.json         # Extract input bits for a specific proof"
    );
}

fn print_help() {
    write_help(&mut std::io::stdout());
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

fn run_generate_v6(conf: PathBuf, out: PathBuf, zstd_level: i32, enable_gadgets: bool) {
    let parsed_data = CompileTimeData::parse(conf).expect("expect data is parsed");
    let inputs = parsed_data.into_compiletime_input();

    let input_wires = inputs.allocate(|| WireId(0));
    let primary_input_count = Groth16VerifyCompressedRawInput::collect_wire_ids(&input_wires).len();
    println!("Primary input count: {primary_input_count}");
    println!(
        "Streaming CKT v6 directly to {} (zstd level {zstd_level}, gadgets={enable_gadgets})...",
        out.display()
    );

    match run_direct_v6_pass(&inputs, &out, zstd_level, enable_gadgets) {
        Ok(summary) => {
            let total_gates = summary.meta.xor_gates + summary.meta.and_gates;
            println!(
                "CKT v6 generation complete: {} total gates ({} XOR, {} AND), gadgets={}, gadget_calls={}, scratch_space={} slots, outputs={:?}",
                total_gates,
                summary.meta.xor_gates,
                summary.meta.and_gates,
                summary.gadget_count,
                summary.gadget_call_count,
                summary.scratch_space,
                summary.outputs
            );
        }
        Err(e) => {
            eprintln!("Error generating CKT v6 circuit: {e}");
            std::process::exit(1);
        }
    }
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
async fn main() -> ExitCode {
    tracing_subscriber::fmt::init();

    let command = parse_args();

    match command {
        Command::Generate { conf } => {
            info!("Running generate command with config on path {:?}", conf);
            run_generate(conf).await;
            ExitCode::SUCCESS
        }
        Command::GenerateV6 {
            conf,
            out,
            zstd_level,
            enable_gadgets,
        } => {
            info!(
                "Running generate-v6 command with config {:?}, out {:?}, zstd_level {}, gadgets {}",
                conf, out, zstd_level, enable_gadgets
            );
            run_generate_v6(conf, out, zstd_level, enable_gadgets);
            ExitCode::SUCCESS
        }
        Command::WriteInputBits { conf } => {
            info!("Running write-input-bits command config on path {:?}", conf);
            run_write_input_bits(conf).await;
            ExitCode::SUCCESS
        }
        Command::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        Command::UsageError(msg) => {
            eprintln!("error: {msg}");
            eprintln!();
            write_help(&mut std::io::stderr());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_generate_v6_defaults_and_flags() {
        assert_eq!(
            parse_args_from(s(&["g16gen", "generate-v6", "conf.json"])),
            Command::GenerateV6 {
                conf: PathBuf::from("conf.json"),
                out: PathBuf::from(DEFAULT_V6_OUTPUT_FILE),
                zstd_level: DEFAULT_ZSTD_LEVEL,
                enable_gadgets: true,
            }
        );

        assert_eq!(
            parse_args_from(s(&[
                "g16gen",
                "generate-v6",
                "conf.json",
                "--out",
                "/tmp/circuit.v6",
                "--zstd-level",
                "6"
            ])),
            Command::GenerateV6 {
                conf: PathBuf::from("conf.json"),
                out: PathBuf::from("/tmp/circuit.v6"),
                zstd_level: 6,
                enable_gadgets: true,
            }
        );

        assert_eq!(
            parse_args_from(s(&[
                "g16gen",
                "generate-v6",
                "--out=custom.v6",
                "--zstd-level=1",
                "--no-gadgets",
                "conf.json",
            ])),
            Command::GenerateV6 {
                conf: PathBuf::from("conf.json"),
                out: PathBuf::from("custom.v6"),
                zstd_level: 1,
                enable_gadgets: false,
            }
        );

        assert_eq!(
            parse_args_from(s(&["g16gen", "generate-v6", "--help"])),
            Command::Help
        );
        assert_eq!(parse_args_from(s(&["g16gen", "--help"])), Command::Help);
        assert_eq!(parse_args_from(s(&["g16gen", "-h"])), Command::Help);

        assert!(matches!(
            parse_args_from(s(&["g16gen"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&["g16gen", "unknown-cmd"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&["g16gen", "generate-v6"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&["g16gen", "generate-v6", "conf.json", "--bogus"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&["g16gen", "generate-v6", "conf.json", "--out"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&["g16gen", "generate-v6", "conf.json", "--zstd-level"])),
            Command::UsageError(_)
        ));
        assert!(matches!(
            parse_args_from(s(&[
                "g16gen",
                "generate-v6",
                "conf.json",
                "--zstd-level",
                "abc"
            ])),
            Command::UsageError(_)
        ));
    }

    #[test]
    fn parse_existing_commands_preserved() {
        assert_eq!(
            parse_args_from(s(&["g16gen", "generate", "c.json"])),
            Command::Generate {
                conf: PathBuf::from("c.json"),
            }
        );
        assert_eq!(
            parse_args_from(s(&["g16gen", "write-input-bits", "r.json"])),
            Command::WriteInputBits {
                conf: PathBuf::from("r.json"),
            }
        );
        assert_eq!(parse_args_from(s(&["g16gen", "help"])), Command::Help);
    }
}

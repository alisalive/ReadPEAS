//! ReadPEAS — CLI entry point for parsing LinPEAS/WinPEAS output.

#![forbid(unsafe_code)]

use std::env;
use std::io::{IsTerminal, Read};
use std::process::ExitCode;

use readpeas::extractor::extract;
use readpeas::input::decode_input;
use readpeas::markdown::write_markdown_opts;
use readpeas::postprocess::{compute_diff, diff_line, load_previous_result, redact_result};
use readpeas::terminal::{print_banner, print_default, print_results, print_tldr, print_top};
use readpeas::util::sanitize_terminal;
use readpeas::VERSION;

const USAGE: &str = "usage: readpeas <file> [--ip IP] [--port PORT] [--tldr | --top | --all]";

fn print_help() {
    println!("{USAGE}");
    println!();
    println!("Parse LinPEAS output and show privesc commands.");
    println!();
    println!("Output modes (terminal, in order of precedence):");
    println!("  (default)  show ONLY the single best paste-ready privesc command");
    println!("  --tldr     print ONLY that command (or steps), nothing else");
    println!("  --top      print up to 3 best paste-ready findings, compact");
    println!("  --all      show every finding, fully decorated (old default behavior)");
    println!();
    println!("positional arguments:");
    println!("  FILE                  path to LinPEAS output file");
    println!();
    println!("options:");
    println!("  -h, --help            show this help message and exit");
    println!("  -f FILE, --file FILE  alternate way to pass the file (deprecated, use the positional argument instead)");
    println!("  -o FORMAT, --output FORMAT");
    println!("                        output format: terminal (default), json, markdown, or sarif");
    println!("  --only SEVERITY       filter findings by severity: critical, high, info");
    println!("  --certainty TIER      only show findings of this certainty: certain, conditional, needs-check");
    println!("  --ip IP               attacker IP (replaces LHOST in all commands)");
    println!("  --port PORT           attacker port (replaces LPORT in all commands, default 4444)");
    println!("  --all                 show every finding with full decoration (old default terminal behavior)");
    println!("  --tldr                print ONLY the single best paste-ready command(s), nothing else");
    println!("  --top                 print up to 3 best paste-ready findings, compact");
    println!("  --redact              mask credentials/passwords in all output (terminal, json, markdown, sarif)");
    println!("  --diff PREV.json      compare with a previous `-o json` result: new / resolved findings");
    println!("  --fail-on LEVEL       exit 3 if any finding has severity >= LEVEL (critical|high|medium|low)");
    println!("  --version             show program's version number and exit");
}

struct Args {
    file: Option<String>,
    file_flag: Option<String>,
    output: String,
    only: Option<String>,
    certainty: Option<String>,
    ip: Option<String>,
    port: i64,
    all: bool,
    tldr: bool,
    top: bool,
    redact: bool,
    diff: Option<String>,
    fail_on: Option<String>,
}

fn arg_error(msg: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("readpeas: error: {msg}");
    std::process::exit(2);
}

fn need_value(argv: &[String], i: &mut usize, inline: &Option<String>, name: &str) -> String {
    if let Some(v) = inline {
        return v.clone();
    }
    *i += 1;
    if *i >= argv.len() {
        arg_error(&format!("argument {name}: expected one argument"));
    }
    argv[*i].clone()
}

fn parse_args() -> Args {
    let argv: Vec<String> = env::args().skip(1).collect();
    let mut args = Args {
        file: None,
        file_flag: None,
        output: "terminal".to_string(),
        only: None,
        certainty: None,
        ip: None,
        port: 4444,
        all: false,
        tldr: false,
        top: false,
        redact: false,
        diff: None,
        fail_on: None,
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < argv.len() {
        let a = argv[i].clone();
        if positional_only || !a.starts_with('-') || a == "-" {
            if args.file.is_none() {
                args.file = Some(a);
            } else {
                arg_error(&format!("unrecognized arguments: {a}"));
            }
            i += 1;
            continue;
        }
        if a == "--" {
            positional_only = true;
            i += 1;
            continue;
        }

        let (name, inline_val) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };

        match name.as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--version" => {
                println!("readpeas {VERSION}");
                std::process::exit(0);
            }
            "-o" | "--output" => {
                let val = need_value(&argv, &mut i, &inline_val, "-o/--output");
                if !matches!(val.as_str(), "terminal" | "json" | "markdown" | "sarif") {
                    arg_error(&format!(
                        "argument -o/--output: invalid choice: '{val}' (choose from 'terminal', 'json', 'markdown', 'sarif')"
                    ));
                }
                args.output = val;
            }
            "--only" => {
                args.only = Some(need_value(&argv, &mut i, &inline_val, "--only"));
            }
            "--certainty" => {
                let val = need_value(&argv, &mut i, &inline_val, "--certainty");
                if !matches!(val.as_str(), "certain" | "conditional" | "needs-check") {
                    arg_error(&format!(
                        "argument --certainty: invalid choice: '{val}' (choose from 'certain', 'conditional', 'needs-check')"
                    ));
                }
                args.certainty = Some(val);
            }
            "--ip" => {
                args.ip = Some(need_value(&argv, &mut i, &inline_val, "--ip"));
            }
            "--port" => {
                let val = need_value(&argv, &mut i, &inline_val, "--port");
                match val.parse::<i64>() {
                    Ok(p) => args.port = p,
                    Err(_) => arg_error(&format!("argument --port: invalid int value: '{val}'")),
                }
            }
            "-f" | "--file" => {
                args.file_flag = Some(need_value(&argv, &mut i, &inline_val, "-f/--file"));
            }
            "--all" => args.all = true,
            "--tldr" => args.tldr = true,
            "--top" => args.top = true,
            "--redact" => args.redact = true,
            "--diff" => {
                args.diff = Some(need_value(&argv, &mut i, &inline_val, "--diff"));
            }
            "--fail-on" => {
                let val = need_value(&argv, &mut i, &inline_val, "--fail-on");
                if !matches!(val.as_str(), "critical" | "high" | "medium" | "low") {
                    arg_error(&format!(
                        "argument --fail-on: invalid choice: '{val}' (choose from 'critical', 'high', 'medium', 'low')"
                    ));
                }
                args.fail_on = Some(val);
            }
            _ => arg_error(&format!("unrecognized arguments: {a}")),
        }
        i += 1;
    }

    args
}

fn sev_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

fn main() -> ExitCode {
    let args = parse_args();

    // Always shown, except: -o json/markdown/sarif (machine/file output), and --tldr
    // when stdout is piped/redirected (paste-ready output must stay clean).
    let suppress_banner = matches!(args.output.as_str(), "json" | "markdown" | "sarif")
        || (args.tldr && !std::io::stdout().is_terminal());
    if !suppress_banner {
        print_banner();
    }

    // ── Input ──────────────────────────────────────────────────────────────────
    let filepath: Option<String> = args.file.clone().or(args.file_flag.clone());

    let raw_text: String;
    let path_for_md: Option<String>;
    if let Some(path) = &filepath {
        if !std::path::Path::new(path).is_file() {
            eprintln!("error: file not found: {path}");
            return ExitCode::from(1);
        }
        match std::fs::read(path) {
            Ok(bytes) => raw_text = decode_input(bytes),
            Err(e) => {
                eprintln!("error: cannot read file: {path}: {e}");
                return ExitCode::from(1);
            }
        }
        path_for_md = Some(path.clone());
    } else if !std::io::stdin().is_terminal() {
        let mut buf = Vec::new();
        if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
            eprintln!("error: cannot read stdin: {e}");
            return ExitCode::from(1);
        }
        raw_text = decode_input(buf);
        path_for_md = None;
    } else {
        eprintln!("{USAGE}");
        eprintln!("error: provide a file path, -f FILE, or pipe input via stdin");
        return ExitCode::from(1);
    }

    // ── Process ────────────────────────────────────────────────────────────────
    let mut result = extract(&raw_text);

    if result.error.is_some() && result.total == 0 {
        eprintln!("[!] {}", result.error.as_deref().unwrap_or(""));
        return ExitCode::from(1);
    }

    // ── v2: optional secret redaction (before any output) ─────────────────────
    if args.redact {
        let masked = redact_result(&mut result);
        if !suppress_banner && masked > 0 {
            eprintln!("[i] --redact: masked {masked} secret value(s) in the output");
        }
    }

    // ── v2: optional baseline diff ────────────────────────────────────────────
    if let Some(prev_path) = &args.diff {
        match load_previous_result(prev_path) {
            Ok(prev) => {
                let diff = compute_diff(&prev, &result, prev_path);
                if args.output == "terminal" && !args.tldr {
                    eprintln!("[i] {}", diff_line(&diff));
                }
                result.diff = Some(diff);
            }
            Err(e) => {
                eprintln!("[!] --diff: cannot load {prev_path}: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // ── Optional certainty filter (terminal views) ────────────────────────────
    if let Some(tier) = &args.certainty {
        let tier = tier.clone();
        let before = result.total;
        result.findings.retain(|f| f.certainty.as_deref() == Some(tier.as_str()));
        result.total = result.findings.len();
        if args.output == "terminal" && !args.tldr && !suppress_banner {
            eprintln!("[i] --certainty {tier}: showing {} of {} findings", result.total, before);
        }
    }

    // ── Output ─────────────────────────────────────────────────────────────────
    let ip = args.ip.as_deref();
    if args.output == "json" {
        match serde_json::to_string_pretty(&result) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: cannot serialize JSON: {e}");
                return ExitCode::from(1);
            }
        }
    } else if args.output == "sarif" {
        let sarif = readpeas::sarif::to_sarif(&result);
        match serde_json::to_string_pretty(&sarif) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: cannot serialize SARIF: {e}");
                return ExitCode::from(1);
            }
        }
    } else if args.output == "markdown" {
        match write_markdown_opts(&result, path_for_md.as_deref(), false) {
            Ok(md_name) => println!("Saved: {}", sanitize_terminal(&md_name)),
            Err(e) => {
                eprintln!("error: cannot write markdown report: {e}");
                return ExitCode::from(1);
            }
        }
    } else if args.tldr {
        print_tldr(&result, ip, args.port);
    } else if args.top {
        print_top(&result, ip, args.port, 3);
    } else if args.all {
        print_results(&result, args.only.as_deref(), ip, args.port);
    } else {
        print_default(&result, ip, args.port);
    }

    // ── v2: --fail-on CI gate ──────────────────────────────────────────────────
    if let Some(threshold) = &args.fail_on {
        let threshold_rank = sev_rank(&threshold.to_uppercase());
        let hit = result
            .findings
            .iter()
            .any(|f| sev_rank(&f.severity) <= threshold_rank);
        if hit {
            eprintln!(
                "[x] FAIL-ON: at least one finding meets severity >= '{}'",
                threshold
            );
            return ExitCode::from(3);
        }
    }

    ExitCode::SUCCESS
}

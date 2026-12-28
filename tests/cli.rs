//! End-to-end CLI tests for the compiled `readpeas` binary.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_readpeas")
}

fn sample(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("samples")
        .join(name)
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run readpeas")
}

#[test]
fn version_flag() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "readpeas 1.0.0");
}

#[test]
fn missing_file_errors() {
    let out = run(&["definitely-not-a-file.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("error: file not found"));
}

#[test]
fn json_output_is_valid_and_matches_totals() {
    let s = sample("dogcat.txt");
    let out = run(&[s.to_str().unwrap(), "-o", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(v["os"], "linux");
    assert_eq!(v["total"], 9);
    assert!(v["findings"].is_array());
    assert!(v.get("error").is_none());
    // every finding has primary_command & other_commands attached
    for f in v["findings"].as_array().unwrap() {
        assert!(f.get("primary_command").is_some());
        assert!(f.get("other_commands").is_some());
    }
}

#[test]
fn tldr_when_piped_is_clean_command_only() {
    let s = sample("lp_fowsniff.txt");
    let out = run(&[s.to_str().unwrap(), "--tldr", "--ip", "10.10.10.10"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "sudo /usr/bin/vim -c ':shell'");
    assert!(!stdout.contains('\x1b'), "no ANSI codes in piped --tldr");
}

#[test]
fn ip_port_substitution_in_default_mode() {
    let s = sample("lp_fowsniff.txt");
    let out = run(&[s.to_str().unwrap(), "--top", "--ip", "10.10.10.10", "--port", "9001"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("10.10.10.10/9001") || stdout.contains("10.10.10.10"));
    assert!(!stdout.contains("LHOST"));
    assert!(!stdout.contains("LPORT"));
}

#[test]
fn only_filter_works() {
    let s = sample("lp_fowsniff.txt");
    let out = run(&[s.to_str().unwrap(), "--all", "--only", "critical"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[CRITICAL]"));
    assert!(!stdout.contains("[HIGH]"));
    assert!(!stdout.contains("[INFO]"));
}

#[test]
fn stdin_input_works() {
    let data = std::fs::read(sample("dogcat.txt")).unwrap();
    let mut child = Command::new(bin())
        .args(["-o", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&data).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total"], 9);
}

#[test]
fn windows_input_is_rejected() {
    let dir = std::env::temp_dir().join(format!("readpeas-win-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("win.txt");
    std::fs::write(&p, "WinPEAS banner\nwindows privilege escalation\n").unwrap();
    let out = run(&[p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Only Linux supported"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn markdown_output_creates_file() {
    let dir = std::env::temp_dir().join(format!("readpeas-md-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let s = sample("dogcat.txt");
    let out = Command::new(bin())
        .args([s.to_str().unwrap(), "-o", "markdown"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Saved: dogcat.md"), "stdout: {stdout}");
    let md = std::fs::read_to_string(dir.join("dogcat.md")).unwrap();
    assert!(md.contains("# ReadPEAS Report"));
    assert!(md.contains("**File:** dogcat.txt"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_f_flag_and_positional_precedence() {
    let s = sample("dogcat.txt");
    let other = sample("lp_fowsniff.txt");
    // -f alone
    let out = run(&["-f", s.to_str().unwrap(), "-o", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total"], 9);
    // positional wins over -f
    let out = run(&[other.to_str().unwrap(), "-f", s.to_str().unwrap(), "-o", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total"], 5);
}

#[test]
fn invalid_output_choice_exits_2() {
    let s = sample("dogcat.txt");
    let out = run(&[s.to_str().unwrap(), "-o", "xml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid choice"));
}

#[test]
fn default_mode_banner_and_hint_present() {
    let s = sample("lp_fowsniff.txt");
    let out = run(&[s.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LinPEAS output reader"));
    assert!(stdout.contains("sudo -> vim"));
    assert!(stdout.contains("Run with --all to see all 5 findings."));
}

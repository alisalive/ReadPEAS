//! Print ReadPEAS findings to the terminal with ANSI colors.

use serde_json::Value;
use std::env;
use std::io::IsTerminal;

use crate::model::{ExtractResult, Finding};
use crate::priority::{select_best, select_top};
use crate::util::{python_repr, sanitize_terminal};

// ── ANSI color constants ───────────────────────────────────────────────────────
pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RED: &str = "\x1b[31m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";

const BANNER_RGB: (u8, u8, u8) = (217, 119, 87); // #D97757
use crate::VERSION;

fn divider() -> String {
    format!("{DIM}{}{RESET}", "-".repeat(60))
}

fn no_color() -> bool {
    match env::var("NO_COLOR") {
        Ok(v) => !v.is_empty(),
        Err(_) => false,
    }
}

fn colorize(text: &str, r: u8, g: u8, b: u8) -> String {
    if !std::io::stdout().is_terminal() || no_color() {
        text.to_string()
    } else {
        format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m")
    }
}

pub fn severity_color(severity: &str) -> String {
    match severity {
        "CRITICAL" => format!("{RED}{BOLD}"),
        "HIGH" => format!("{YELLOW}{BOLD}"),
        "INFO" => CYAN.to_string(),
        _ => RESET.to_string(),
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

pub fn print_banner() {
    let (r, g, b) = BANNER_RGB;
    println!("{}", colorize("  ____                _ ____  _____    _    ____  ", r, g, b));
    println!("{}", colorize(r" |  _ \ ___  __ _  __| |  _ \| ____|  / \  / ___| ", r, g, b));
    println!("{}", colorize(r" | |_) / _ \/ _` |/ _` | |_) |  _|   / _ \ \___ \ ", r, g, b));
    println!("{}", colorize(r" |  _ <  __/ (_| | (_| |  __/| |___ / ___ \ ___) |", r, g, b));
    println!("{}", colorize(r" |_| \_\___|\__,_|\__,_|_|   |_____/_/   \_\____/ ", r, g, b));
    println!("{DIM}  LinPEAS output reader  v{VERSION}{RESET}");
    println!();
}

pub fn print_summary(result: &ExtractResult) {
    println!(
        "{CYAN}[*] OS: {}{RESET}",
        sanitize_terminal(&result.os)
    );
    println!("{CYAN}[*] Total findings: {}{RESET}", result.total);
    if result.coverage.modules_total > 0 {
        println!(
            "{CYAN}[*] Coverage: {}/{} modules matched ({} section(s) parsed){RESET}",
            result.coverage.modules_matched,
            result.coverage.modules_total,
            result.coverage.sections_parsed
        );
    }
    if result.coverage.truncated_suspicion {
        println!(
            "{YELLOW}[!] No LinPEAS section headers recognized — the dump may be truncated, reformatted, or not a LinPEAS output{RESET}"
        );
    }
    if let Some(error) = &result.error {
        println!("{YELLOW}[!] {}{RESET}", sanitize_terminal(error));
    }
    println!();
}

fn certainty_label(f: &Finding) -> &str {
    f.certainty.as_deref().unwrap_or("")
}

fn g(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("")
}

/// Return the one-line "[SEVERITY] type -> target (...)" header for a finding.
pub fn finding_header(finding: &Finding) -> String {
    let severity = &finding.severity;
    let ftype = finding.ftype.as_str();

    let header: String = match ftype {
        "cron" | "writable_cron" => format!(
            "[{severity}] {ftype} -> {} (every: {}, run_as: {})",
            g(&finding.script),
            g(&finding.schedule),
            g(&finding.run_as)
        ),
        "writable_file" => format!("[{severity}] {ftype} -> {}", g(&finding.file)),
        "pythonpath" => {
            let mut h = format!(
                "[{severity}] {ftype} -> {} ({})  [SETENV]",
                g(&finding.full_path),
                g(&finding.script)
            );
            if !finding.nopasswd.unwrap_or(true) {
                h.push_str("  (password required)");
            }
            h
        }
        "ld_preload" => {
            let mut h = format!(
                "[{severity}] {ftype} -> {} (via: {})",
                g(&finding.env_var),
                g(&finding.sudo_command)
            );
            if !finding.nopasswd.unwrap_or(true) {
                h.push_str("  (password required)");
            }
            h
        }
        "nfs" => format!(
            "[{severity}] {ftype} -> {} (no_root_squash)",
            g(&finding.export_path)
        ),
        "path_hijack" => format!(
            "[{severity}] {ftype} -> {}  [{}]",
            g(&finding.writable_dir),
            g(&finding.note)
        ),
        "group" => format!(
            "[{severity}] {ftype} -> {}  {}",
            g(&finding.group),
            g(&finding.description)
        ),
        "systemd_service" => format!("[{severity}] {ftype} -> {}", g(&finding.service_path)),
        "logrotate" => format!("[{severity}] {ftype} -> {}  (logrotten)", g(&finding.log_path)),
        "mysql_udf" => {
            format!("[{severity}] {ftype} -> mysqld running as root  (UDF injection)")
        }
        "docker_sock" => format!("[{severity}] {ftype} -> /var/run/docker.sock  (writable)"),
        "credential" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            python_repr(g(&finding.password)),
            g(&finding.context)
        ),
        "wildcard_injection" => {
            let mut h = format!(
                "[{severity}] {ftype} -> {} (tar wildcard in cron)",
                g(&finding.script)
            );
            let working_dir = g(&finding.working_dir);
            if !working_dir.is_empty() {
                h.push_str(&format!("  [workdir: {working_dir}]"));
            }
            h
        }
        "motd_writable" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.motd_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "runs as root on SSH login"
            }
        ),
        "lxd_group" | "docker_group" => {
            format!("[{severity}] {ftype} -> {}", g(&finding.description))
        }
        "tmux_socket" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.socket_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "root tmux session"
            }
        ),
        "service_binary" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.binary_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "writable service binary"
            }
        ),
        "ssh_keys" => {
            let enc_str = match finding.encrypted.as_ref() {
                Some(Value::Bool(false)) => "unencrypted",
                Some(Value::Bool(true)) => "encrypted",
                _ => "unknown encryption",
            };
            format!("[{severity}] {ftype} -> {}  ({enc_str})", g(&finding.key_path))
        }
        "screen_exploit" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.binary_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "EDB-41154"
            }
        ),
        "writable_cron_d" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.cron_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "world-writable cron.d file"
            }
        ),
        "writable_exec_script" => format!(
            "[{severity}] {ftype} -> {}  ({})",
            g(&finding.script_path),
            if finding.description.is_some() {
                g(&finding.description)
            } else {
                "group-writable exec script"
            }
        ),
        "sudo_not_root_bypass" => format!(
            "[{severity}] {ftype} -> {} ({})  [{}]",
            g(&finding.binary),
            g(&finding.full_path),
            g(&finding.cve)
        ),
        "kernel_exploit" => format!(
            "[{severity}] {ftype} -> {}  [{}]",
            g(&finding.name),
            g(&finding.cve)
        ),
        _ => {
            // sudo / suid / capabilities
            let mut h = format!(
                "[{severity}] {ftype} -> {} ({})",
                g(&finding.binary),
                g(&finding.full_path)
            );
            if let Some(caps) = &finding.caps {
                if !caps.is_empty() {
                    h.push_str(&format!("  [{caps}]"));
                }
            }
            if ftype == "sudo" && !finding.nopasswd.unwrap_or(true) {
                h.push_str("  (password required)");
            }
            h
        }
    };

    sanitize_terminal(&header)
}

pub fn inject_ip_port(cmd: &str, ip: Option<&str>, port: i64) -> String {
    match ip {
        Some(ip) => cmd.replace("LHOST", ip).replace("LPORT", &port.to_string()),
        None => cmd.to_string(),
    }
}

pub fn print_finding(finding: &Finding, ip: Option<&str>, port: i64) {
    let color = severity_color(&finding.severity);
    println!("{color}{}{RESET}", finding_header(finding));

    // v2 metadata line: certainty tier + taxonomy anchors.
    let mut meta: Vec<String> = Vec::new();
    if !certainty_label(finding).is_empty() {
        meta.push(format!("certainty: {}", certainty_label(finding)));
    }
    if let Some(m) = &finding.mitre_attack {
        meta.push(format!("MITRE: {m}"));
    }
    if let Some(c) = &finding.cis_control {
        meta.push(format!("CIS: {c}"));
    }
    if !meta.is_empty() {
        println!("{DIM}  {}{RESET}", sanitize_terminal(&meta.join(" | ")));
    }
    if let Some(eff) = &finding.effect {
        if !eff.is_empty() {
            println!("{DIM}  Effect: {}{RESET}", sanitize_terminal(eff));
        }
    }
    if let Some(verify) = &finding.verify {
        if !verify.is_empty() {
            println!("{DIM}  Verify: {}{RESET}", sanitize_terminal(verify));
        }
    }
    let _ftype = finding.ftype.as_str();
    // Show investigation note (unknown SUID binaries, restricted sudo args, DAC caps…)
    if finding.note.as_deref().is_some_and(|n| !n.is_empty()) {
        println!(
            "{DIM}  Note: {}{RESET}",
            sanitize_terminal(finding.note.as_deref().unwrap_or(""))
        );
    }

    if !finding.commands.is_empty() {
        let rendered: Vec<String> = finding
            .commands
            .iter()
            .map(|c| inject_ip_port(c, ip, port))
            .collect();
        println!("{DIM}TRY FIRST:{RESET}");
        println!("  {BOLD}$ {RESET}{}", sanitize_terminal(&rendered[0]));
        if rendered.len() > 1 {
            println!("{DIM}Other options ({} more):{RESET}", rendered.len() - 1);
            for cmd in &rendered[1..] {
                println!("  {BOLD}$ {RESET}{}", sanitize_terminal(cmd));
            }
        }
    } else {
        println!("{DIM}No exploit commands found.{RESET}");
    }
}

pub fn print_results(
    result: &ExtractResult,
    only_severity: Option<&str>,
    ip: Option<&str>,
    port: i64,
) {
    print_summary(result);

    let findings: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| match only_severity {
            Some(sev) => f.severity == sev.to_uppercase(),
            None => true,
        })
        .collect();

    for (i, finding) in findings.iter().enumerate() {
        if i > 0 {
            println!("{}", divider());
        }
        print_finding(finding, ip, port);
    }

    if findings.is_empty() {
        println!("{DIM}No findings to display.{RESET}");
    }
    println!();
}

pub fn print_default(result: &ExtractResult, ip: Option<&str>, port: i64) {
    let total = result.total;
    let (best, manual_only) = select_best(&result.findings);

    let Some(best) = best else {
        println!("{DIM}No actionable privesc findings.{RESET}");
        return;
    };

    let color = severity_color(&best.severity);
    println!("{color}{}{RESET}", finding_header(best));
    if !certainty_label(best).is_empty() {
        println!(
            "{DIM}  certainty: {} | MITRE: {}{RESET}",
            certainty_label(best),
            best.mitre_attack.as_deref().unwrap_or("N/A")
        );
    }
    if let Some(verify) = &best.verify {
        if !verify.is_empty() {
            println!("{DIM}  verify: {}{RESET}", sanitize_terminal(verify));
        }
    }

    if manual_only {
        println!("{DIM}  Manual investigation required — no direct paste-ready command.{RESET}");
        println!("{DIM}  See --all for details.{RESET}");
    } else if let Some(primary) = &best.primary_command {
        for cmd in primary {
            println!("  {}", sanitize_terminal(&inject_ip_port(cmd, ip, port)));
        }
    }

    println!();
    println!("{DIM}Run with --all to see all {total} findings.{RESET}");
}

pub fn print_tldr(result: &ExtractResult, ip: Option<&str>, port: i64) {
    let (best, manual_only) = select_best(&result.findings);
    if let Some(best) = best {
        if !manual_only {
            if let Some(primary) = &best.primary_command {
                for cmd in primary {
                    println!("{}", sanitize_terminal(&inject_ip_port(cmd, ip, port)));
                }
            }
        }
    }
}

pub fn print_top(result: &ExtractResult, ip: Option<&str>, port: i64, n: usize) {
    let top = select_top(&result.findings, n);
    if top.is_empty() {
        println!("{DIM}No paste-ready findings.{RESET}");
        return;
    }

    let len = top.len();
    for (i, finding) in top.iter().enumerate() {
        let color = severity_color(&finding.severity);
        let cert = certainty_label(finding);
        let cert_suffix = if cert.is_empty() {
            String::new()
        } else {
            format!("  [{cert}]")
        };
        println!("{color}{}. {}{cert_suffix}{RESET}", i + 1, finding_header(finding));
        if let Some(primary) = &finding.primary_command {
            for cmd in primary {
                println!("     {}", sanitize_terminal(&inject_ip_port(cmd, ip, port)));
            }
        }
        if i + 1 < len {
            println!();
        }
    }
}

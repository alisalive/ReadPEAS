//! Cross-reference cron jobs with confirmed writable paths to find exploitable cron scripts.

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::model::Finding;
use crate::modules::cron::{generate_commands, parse_cron_section};
use crate::util::first_token;

fn abs_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(/[^\s;|&><'"\\]+)"#).unwrap())
}

fn cron_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[\d*/,\-]+\s+){4}[\d*/,\-]|^\s*@\w+").unwrap())
}

fn perm_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([-dlbcsp](?:[r-][w-][xsStT-]){3})").unwrap())
}

fn contents_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^Contents of /").unwrap())
}

fn is_perm_writable(perm: &str) -> bool {
    let b = perm.as_bytes();
    b.len() >= 10 && (b[5] == b'w' || b[8] == b'w')
}

fn is_executable(perm: &str) -> bool {
    let b = perm.as_bytes();
    b.len() >= 10
        && (matches!(b[3], b'x' | b's')
            || matches!(b[6], b'x' | b's')
            || matches!(b[9], b'x' | b't'))
}

/// Extract writable absolute paths from LinPEAS section text.
/// Returns (confirmed, cron_path).
pub fn parse_writable_paths(section_text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut confirmed: BTreeSet<String> = BTreeSet::new();
    let mut cron_path: BTreeSet<String> = BTreeSet::new();

    for raw_line in section_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if cron_line_re().is_match(line) {
            continue;
        }
        if contents_header_re().is_match(line) {
            continue;
        }
        if line.starts_with("#!")
            || line.starts_with("cd ")
            || line.starts_with("SHELL=")
            || line.starts_with("PATH=")
        {
            continue;
        }

        if let Some(perm_m) = perm_line_re().captures(line) {
            let perm = &perm_m[1];
            if !is_perm_writable(perm) {
                continue;
            }
            for m in abs_path_re().captures_iter(line) {
                let path = m[1].trim_end_matches(['.', ',', ';', ':', ')']);
                if !path.is_empty() {
                    if is_executable(perm) {
                        cron_path.insert(path.to_string());
                    } else {
                        confirmed.insert(path.to_string());
                    }
                }
            }
        } else {
            for m in abs_path_re().captures_iter(line) {
                let path = m[1].trim_end_matches(['.', ',', ';', ':', ')']);
                if !path.is_empty() {
                    confirmed.insert(path.to_string());
                }
            }
        }
    }

    (confirmed, cron_path)
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    let jobs = parse_cron_section(section_text);
    let (confirmed, cron_path) = parse_writable_paths(section_text);
    let all_writable: BTreeSet<&String> = confirmed.iter().chain(cron_path.iter()).collect();

    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut cron_scripts: BTreeSet<String> = BTreeSet::new();

    for job in &jobs {
        let script = first_token(&job.command).to_string();
        if !script.starts_with('/') {
            continue;
        }
        cron_scripts.insert(script.clone());
        if !all_writable.contains(&script) {
            continue;
        }
        if seen.contains(&script) {
            continue;
        }
        seen.insert(script.clone());

        let severity = if job.user == "root" {
            "CRITICAL"
        } else {
            "HIGH"
        };
        findings.push(Finding {
            script: Some(script.clone()),
            schedule: Some(job.schedule.clone()),
            run_as: Some(job.user.clone()),
            severity: severity.to_string(),
            ftype: "writable_cron".to_string(),
            commands: generate_commands(&script),
            ..Default::default()
        });
    }

    // Report writable executable scripts in cron PATH not directly called by cron
    let indirect: Vec<String> = cron_path
        .iter()
        .filter(|s| !cron_scripts.contains(*s) && !seen.contains(*s))
        .cloned()
        .collect();
    for script in indirect {
        seen.insert(script.clone());
        findings.push(Finding {
            script: Some(script.clone()),
            schedule: Some("(cron PATH)".to_string()),
            run_as: Some("indirect".to_string()),
            severity: "HIGH".to_string(),
            ftype: "writable_cron".to_string(),
            commands: generate_commands(&script),
            ..Default::default()
        });
    }

    findings
}

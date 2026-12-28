//! Compute the single best paste-ready privesc command per finding.
//!
//! Each module's `commands` list mixes investigation hints, comments, and
//! alternative one-liners in different shapes. This module inspects the
//! `type` of a finding and extracts a `primary_command` (a short list of
//! genuinely paste-ready commands) plus `other_commands` (everything else,
//! shown only in --all mode).

use crate::model::Finding;

const ELIGIBLE_SEVERITIES: [&str; 3] = ["CRITICAL", "HIGH", "MEDIUM"];

/// Explicit tie-break order: earlier entries win when severity is equal.
const MODULE_PRIORITY: [&str; 32] = [
    "sudo",
    "sudo_not_root_bypass",
    "doas",
    "sudo_cve",
    "suid",
    "capabilities",
    "kernel_exploit",
    "writable_exec_script",
    "writable_cron",
    "cron",
    "writable_cron_d",
    "motd_writable",
    "lxd_group",
    "docker_group",
    "docker_sock",
    "screen_exploit",
    "nfs",
    "systemd_service",
    "logrotate",
    "mysql_udf",
    "service_binary",
    "ld_preload",
    "pythonpath",
    "ssh_keys",
    "wildcard_injection",
    "tmux_socket",
    "credential",
    "writable_file",
    "shadow_readable",
    "setgid",
    "group",
    "path_hijack",
];

/// Types whose primary command is simply the first entry in `commands`.
const FIRST: [&str; 8] = [
    "sudo",
    "doas",
    "cron",
    "writable_cron",
    "ld_preload",
    "writable_cron_d",
    "motd_writable",
    "docker_group",
];

/// Types where `commands` may start with a label/comment before the real one-liner.
const FIRST_NONCOMMENT: [&str; 2] = ["capabilities", "docker_sock"];

/// Types where `commands` is a single complete sequential exploit with no comments.
const LEADING_STOP_AT_COMMENT: [&str; 2] = ["nfs", "mysql_udf"];

/// Types where the real exploit is `commands[:k]` (up to first comment) PLUS
/// a final command that appears right after that comment.
const LEADING_PLUS_TRAILING: [&str; 3] = ["systemd_service", "logrotate", "service_binary"];

/// Types where every comment line is just noise — keep everything else, in order.
const SEQUENCE_FILTER_COMMENTS: [&str; 8] = [
    "credentials",
    "wildcard_injection",
    "ssh_keys",
    "screen_exploit",
    "sudo_not_root_bypass",
    "kernel_exploit",
    "sudo_cve",
    "shadow_readable",
];

/// Types where the real commands are the contiguous non-comment run right after
/// the first comment line.
const RUN_AFTER_FIRST_COMMENT: [&str; 2] = ["lxd_group", "writable_exec_script"];

/// Placeholder tokens that mean "you must fill this in manually".
const PLACEHOLDER_TOKENS: [&str; 6] = [
    "PASTE_HASH_HERE",
    "<service-name>",
    "TARGET_BINARY",
    "<ID>",
    "<user>",
    "<target>",
];

fn is_comment(cmd: &str) -> bool {
    cmd.trim().starts_with('#')
}

fn first_noncomment(commands: &[String]) -> Vec<String> {
    for cmd in commands {
        if !is_comment(cmd) {
            return vec![cmd.clone()];
        }
    }
    Vec::new()
}

fn leading_until_comment(commands: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for cmd in commands {
        if is_comment(cmd) {
            break;
        }
        result.push(cmd.clone());
    }
    result
}

fn sequence_filter_comments(commands: &[String]) -> Vec<String> {
    commands
        .iter()
        .filter(|cmd| !is_comment(cmd))
        .cloned()
        .collect()
}

fn run_after_first_comment(commands: &[String]) -> Vec<String> {
    let Some(idx) = commands.iter().position(|c| is_comment(c)) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for cmd in commands.iter().skip(idx + 1) {
        if is_comment(cmd) {
            break;
        }
        result.push(cmd.clone());
    }
    result
}

fn strip_placeholders(commands: Vec<String>) -> Vec<String> {
    commands
        .into_iter()
        .filter(|c| !PLACEHOLDER_TOKENS.iter().any(|tok| c.contains(tok)))
        .collect()
}

/// Return the genuinely paste-ready primary command(s) for a finding, or [] if none.
pub fn get_primary_commands(finding: &Finding) -> Vec<String> {
    let ftype = finding.ftype.as_str();
    let commands = &finding.commands;
    if commands.is_empty() {
        return Vec::new();
    }

    let result: Vec<String> = if FIRST.contains(&ftype) {
        vec![commands[0].clone()]
    } else if FIRST_NONCOMMENT.contains(&ftype) {
        first_noncomment(commands)
    } else if ftype == "suid" {
        if is_comment(&commands[0]) {
            Vec::new()
        } else {
            vec![commands[0].clone()]
        }
    } else if LEADING_STOP_AT_COMMENT.contains(&ftype) {
        leading_until_comment(commands)
    } else if LEADING_PLUS_TRAILING.contains(&ftype) {
        let mut r = leading_until_comment(commands);
        r.extend(run_after_first_comment(commands));
        r
    } else if SEQUENCE_FILTER_COMMENTS.contains(&ftype) {
        sequence_filter_comments(commands)
    } else if RUN_AFTER_FIRST_COMMENT.contains(&ftype) {
        run_after_first_comment(commands)
    } else if ftype == "pythonpath" {
        if commands.len() > 1 {
            commands[1..].to_vec()
        } else {
            Vec::new()
        }
    } else if ftype == "tmux_socket" {
        if commands.len() > 1 {
            vec![commands[1].clone()]
        } else {
            Vec::new()
        }
    } else if ftype == "writable_file" {
        let file_path = finding.file.as_deref().unwrap_or("");
        if file_path == "/etc/passwd" {
            if commands.len() >= 2 {
                commands[..2].to_vec()
            } else {
                Vec::new()
            }
        } else if file_path == "/etc/shadow" {
            Vec::new() // requires manually pasting a generated hash between steps
        } else {
            commands.clone() // sudoers, crontab: fully paste-ready as-is
        }
    } else {
        Vec::new()
    };

    strip_placeholders(result)
}

/// Mutate each finding to add `primary_command` and `other_commands`.
pub fn attach_primary_commands(findings: &mut [Finding]) {
    for finding in findings.iter_mut() {
        let primary = get_primary_commands(finding);
        let original = finding.commands.clone();
        if !primary.is_empty() {
            finding.other_commands = Some(
                original
                    .iter()
                    .filter(|c| !primary.contains(c))
                    .cloned()
                    .collect(),
            );
        } else {
            finding.other_commands = Some(original);
        }
        finding.primary_command = Some(primary);
    }
}

/// Public module-priority rank (used by the extractor's stable sort).
pub fn module_rank_pub(ftype: &str) -> usize {
    module_rank(ftype)
}

fn module_rank(ftype: &str) -> usize {
    MODULE_PRIORITY
        .iter()
        .position(|m| *m == ftype)
        .unwrap_or(MODULE_PRIORITY.len())
}

/// Rank of a certainty tier: certain (0) < conditional (1) < needs-check (2).
pub fn certainty_rank(c: &str) -> usize {
    match c {
        "certain" => 0,
        "conditional" => 1,
        _ => 2,
    }
}

/// Default certainty tier for a finding (before any explicit override).
pub fn default_certainty(f: &Finding) -> &'static str {
    let has_primary = f
        .primary_command
        .as_ref()
        .map(|p| !p.is_empty())
        .unwrap_or(false);
    match f.ftype.as_str() {
        "sudo" => {
            if f.note
                .as_deref()
                .is_some_and(|n| n.contains("restricts arguments"))
            {
                "needs-check"
            } else if has_primary {
                "certain"
            } else {
                "needs-check"
            }
        }
        "sudo_not_root_bypass" => {
            if f.severity == "CRITICAL" {
                "certain"
            } else {
                "needs-check"
            }
        }
        "sudo_cve" | "kernel_exploit" | "setgid" => "needs-check",
        "suid" | "capabilities" | "doas" => {
            if has_primary {
                "certain"
            } else if f.ftype == "capabilities" {
                "conditional"
            } else {
                "needs-check"
            }
        }
        "docker_group" | "docker_sock" | "lxd_group" | "ssh_keys" | "credential"
        | "tmux_socket" | "screen_exploit" | "writable_file" => "certain",
        "cron" | "writable_cron" | "writable_cron_d" | "motd_writable" | "wildcard_injection"
        | "systemd_service" | "service_binary" | "logrotate" | "ld_preload" | "pythonpath"
        | "mysql_udf" | "nfs" | "path_hijack" | "group" | "shadow_readable" => "conditional",
        _ => {
            if has_primary {
                "conditional"
            } else {
                "needs-check"
            }
        }
    }
}

/// Fill `certainty` on every finding that doesn't have one yet.
pub fn attach_certainty(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if f.certainty.is_none() {
            f.certainty = Some(default_certainty(f).to_string());
        }
    }
}

/// Ordering: certainty tier first (runnable-now beats version guesses), then
/// severity, then module priority.
fn sort_key(f: &Finding) -> (usize, u8, usize) {
    let cert = certainty_rank(f.certainty.as_deref().unwrap_or("conditional"));
    let sev = match f.severity.as_str() {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        "INFO" => 4,
        _ => 4,
    };
    (cert, sev, module_rank(&f.ftype))
}

fn is_eligible(f: &Finding) -> bool {
    ELIGIBLE_SEVERITIES.contains(&f.severity.as_str())
        && f.primary_command
            .as_ref()
            .map(|p| !p.is_empty())
            .unwrap_or(false)
}

/// Return (best_finding, manual_only) for default/--tldr rendering.
pub fn select_best(findings: &[Finding]) -> (Option<&Finding>, bool) {
    let mut eligible: Vec<&Finding> = findings.iter().filter(|f| is_eligible(f)).collect();
    if !eligible.is_empty() {
        eligible.sort_by_key(|f| sort_key(f));
        return (Some(eligible[0]), false);
    }

    let mut manual: Vec<&Finding> = findings
        .iter()
        .filter(|f| ELIGIBLE_SEVERITIES.contains(&f.severity.as_str()) && !f.commands.is_empty())
        .collect();
    if !manual.is_empty() {
        manual.sort_by_key(|f| sort_key(f));
        return (Some(manual[0]), true);
    }

    (None, false)
}

/// Return up to n distinct paste-ready findings, ranked by severity then module priority.
pub fn select_top(findings: &[Finding], n: usize) -> Vec<&Finding> {
    let mut eligible: Vec<&Finding> = findings.iter().filter(|f| is_eligible(f)).collect();
    eligible.sort_by_key(|f| sort_key(f));
    eligible.into_iter().take(n).collect()
}

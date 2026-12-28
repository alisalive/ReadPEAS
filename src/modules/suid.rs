//! Analyze SUID binary findings from LinPEAS output.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::{lookup_suid, Finding};
use crate::util::{basename, normalize_binary_name, replace_binary};

fn perm_str_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([-dl][rwxsStT-]{9})\s").unwrap())
}

const NON_STANDARD_PREFIXES: [&str; 6] = [
    "/nfs_share/",
    "/opt/",
    "/home/",
    "/tmp/",
    "/var/",
    "/srv/",
];
const STANDARD_PREFIXES: [&str; 4] = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"];

/// Well-known system SUID utilities — not interesting for privesc research.
const KNOWN_SAFE: [&str; 22] = [
    "su",
    "sudo",
    "passwd",
    "mount",
    "umount",
    "ping",
    "chsh",
    "gpasswd",
    "newgrp",
    "newuidmap",
    "newgidmap",
    "pkexec",
    "crontab",
    "at",
    "wall",
    "write",
    "ssh-agent",
    "staprun",
    "traceroute6",
    "Xorg",
    "arping",
    "clockdiff",
];

const UNKNOWN_SUID_NOTE: &str = "Unknown SUID binary — investigate manually, may call system commands without full path (PATH hijack risk)";

/// Return True if the line shows SGID permissions but not SUID.
fn is_sgid_only(stripped_line: &str) -> bool {
    let Some(c) = perm_str_re().captures(stripped_line) else {
        return false;
    };
    let perm = c[1].as_bytes();
    if perm.len() < 10 {
        return false;
    }
    let has_suid = perm[3] == b's' || perm[3] == b'S';
    let has_sgid = perm[6] == b's' || perm[6] == b'S';
    has_sgid && !has_suid
}

/// SGID-only binaries that are worth listing (interpreters can run code with
/// the elevated group id; impact is usually limited, hence LOW/needs-check).
const SGID_INTERESTING: [&str; 11] = [
    "bash", "sh", "dash", "zsh", "python", "python2", "python3", "perl", "ruby", "node", "nodejs",
];

/// Return paths of SGID-only entries (group setgid bit, no SUID bit).
pub fn parse_sgid_section(section_text: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for line in section_text.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || !is_sgid_only(stripped) {
            continue;
        }
        for token in stripped.split_whitespace().rev() {
            if token.starts_with('/') {
                if !token.starts_with("/snap/") && !paths.iter().any(|s| s == token) {
                    paths.push(token.to_string());
                }
                break;
            }
        }
    }
    paths
}

pub fn parse_suid_section(section_text: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for line in section_text.lines() {
        let stripped = line.trim();
        if stripped.is_empty() {
            continue;
        }
        if is_sgid_only(stripped) {
            continue;
        }
        // Binary path is the last token starting with '/' (handles ls -l format)
        for token in stripped.split_whitespace().rev() {
            if token.starts_with('/') {
                if !token.starts_with("/snap/") && !seen.iter().any(|s| s == token) {
                    seen.push(token.to_string());
                    paths.push(token.to_string());
                }
                break;
            }
        }
    }
    paths
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    for full_path in parse_suid_section(section_text) {
        let candidates = normalize_binary_name(basename(&full_path));
        let mut matched_as: Option<String> = None;
        let mut commands: Vec<String> = Vec::new();

        for candidate in &candidates {
            let cmds = lookup_suid(candidate);
            if !cmds.is_empty() {
                matched_as = Some(candidate.clone());
                commands = replace_binary(&cmds, candidate, &full_path);
                break;
            }
        }

        let binary_name = basename(&full_path).to_string();
        let non_standard = NON_STANDARD_PREFIXES
            .iter()
            .any(|p| full_path.starts_with(p));
        let in_standard = STANDARD_PREFIXES.iter().any(|p| full_path.starts_with(p));
        let is_known_safe = KNOWN_SAFE.contains(&binary_name.as_str());

        let mut note: Option<String> = None;
        let fallback = vec![format!("{full_path} -p"), full_path.clone()];
        let severity: &str;

        if non_standard {
            // Any SUID binary in a non-standard path is always CRITICAL.
            let mut combined = fallback;
            combined.extend(commands);
            commands = combined;
            severity = "CRITICAL";
        } else if !commands.is_empty() {
            severity = "CRITICAL";
        } else if in_standard && !is_known_safe {
            severity = "HIGH";
            note = Some(UNKNOWN_SUID_NOTE.to_string());
            commands = vec![
                format!("# {UNKNOWN_SUID_NOTE}"),
                format!("strings {full_path}  # look for relative command calls without full path"),
                format!("ltrace {full_path} 2>/dev/null | head -20  # trace library/system calls"),
            ];
        } else {
            severity = "INFO";
        }

        let mut finding = Finding {
            binary: Some(binary_name.clone()),
            full_path: Some(full_path),
            severity: severity.to_string(),
            ftype: "suid".to_string(),
            commands,
            ..Default::default()
        };
        finding.matched_as = matched_as;
        if non_standard {
            finding.non_standard = Some(true);
        }
        finding.note = note;
        if binary_name == "pkexec" && severity == "INFO" {
            finding.note = Some(
                "pkexec is SUID: check `pkexec --version` — polkit < 0.120 is vulnerable to PwnKit (CVE-2021-4034); test only in authorized scope"
                    .to_string(),
            );
            finding.verify = Some("pkexec --version".to_string());
        }
        findings.push(finding);
    }

    // SGID-only entries (v2): report interpreters/shells as LOW / needs-check.
    for full_path in parse_sgid_section(section_text) {
        let binary_name = basename(&full_path).to_string();
        if !SGID_INTERESTING.contains(&binary_name.as_str()) {
            continue;
        }
        findings.push(Finding {
            binary: Some(binary_name),
            full_path: Some(full_path),
            severity: "LOW".to_string(),
            ftype: "setgid".to_string(),
            note: Some(
                "SGID only (egid privileges, not euid root) — rarely yields root; listed for completeness"
                    .to_string(),
            ),
            ..Default::default()
        });
    }

    findings
}

#[cfg(test)]
mod sgid_tests {
    use super::*;

    #[test]
    fn detects_sgid_interpreter_only() {
        let text = "-rwxr-sr-x 1 root root 100 Jan 1 /usr/bin/python3\n-rwxr-sr-x 1 root shadow 100 Jan 1 /usr/bin/unix_chkpwd\n-rwsr-xr-x 1 root root 100 Jan 1 /usr/bin/mount\n";
        let fs = analyze(text);
        let sgid: Vec<&Finding> = fs.iter().filter(|f| f.ftype == "setgid").collect();
        assert_eq!(sgid.len(), 1);
        assert_eq!(sgid[0].binary.as_deref(), Some("python3"));
        assert_eq!(sgid[0].severity, "LOW");
        assert!(sgid[0].commands.is_empty());
    }
}

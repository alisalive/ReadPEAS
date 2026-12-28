//! Detect dangerous group memberships from LinPEAS output.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::Finding;

fn id_groups_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)groups=([^\s]+)").unwrap())
}

fn group_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+\(([^)]+)\)").unwrap())
}

fn current_groups_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)current\s+user\s+groups\s*:\s*(.+)").unwrap())
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

struct GroupInfo {
    name: &'static str,
    severity: &'static str,
    description: &'static str,
    commands: &'static [&'static str],
}

const DANGEROUS_GROUPS: [GroupInfo; 4] = [
    GroupInfo {
        name: "disk",
        severity: "CRITICAL",
        description: "Disk group allows reading raw disk - full filesystem access",
        commands: &[
            "df -h  # find the main disk device (e.g. /dev/sda1)",
            "debugfs /dev/sda1",
            "cat /etc/shadow  # inside debugfs prompt",
            "cat /root/.ssh/id_rsa  # inside debugfs prompt",
        ],
    },
    GroupInfo {
        name: "shadow",
        severity: "CRITICAL",
        description: "Shadow group can read /etc/shadow - crack root hash",
        commands: &[
            "cat /etc/shadow",
            "john /etc/shadow --wordlist=/usr/share/wordlists/rockyou.txt",
            "# Or: hashcat -m 1800 hash.txt /usr/share/wordlists/rockyou.txt",
        ],
    },
    GroupInfo {
        name: "adm",
        severity: "HIGH",
        description: "adm group can read system logs - may contain passwords",
        commands: &[
            "grep -r 'password\\|passwd\\|secret' /var/log/ 2>/dev/null",
            "cat /var/log/auth.log | grep -i 'password'",
        ],
    },
    GroupInfo {
        name: "video",
        severity: "MEDIUM",
        description: "Video group can capture screen content",
        commands: &["cat /dev/fb0 > /tmp/screen.raw (framebuffer screenshot)"],
    },
];

pub fn parse_groups_section(section_text: &str) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    let mut add = |name: &str| {
        let name = name.trim();
        if !name.is_empty() && !seen.iter().any(|s| s == name) {
            seen.push(name.to_string());
            groups.push(name.to_string());
        }
    };

    for raw_line in section_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(m) = id_groups_re().captures(line) {
            for c in group_name_re().captures_iter(&m[1]) {
                add(&c[1]);
            }
            continue;
        }
        if let Some(m) = current_groups_re().captures(line) {
            for name in m[1].split_whitespace() {
                add(name);
            }
        }
    }
    groups
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    let user_groups = parse_groups_section(section_text);
    let mut findings: Vec<Finding> = Vec::new();

    for group in user_groups {
        let Some(info) = DANGEROUS_GROUPS.iter().find(|g| g.name == group) else {
            continue;
        };
        findings.push(Finding {
            group: Some(group),
            severity: info.severity.to_string(),
            ftype: "group".to_string(),
            description: Some(info.description.to_string()),
            commands: info.commands.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        });
    }

    findings.sort_by_key(|f| severity_rank(&f.severity));
    findings
}

//! Readable /etc/shadow detection (v2).
//!
//! When LinPEAS lists /etc/shadow with the other-read bit set (`-rw-r--r--`
//! or `-r--r--r--`), the hashes can be copied and cracked offline.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::Finding;

fn perm_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([-dl][rwxsStT-]{9})\s").unwrap())
}

/// Detect a world-readable /etc/shadow permission line.
pub fn shadow_readable(section_text: &str) -> bool {
    for line in section_text.lines() {
        let stripped = line.trim();
        if !stripped.contains("/etc/shadow") {
            continue;
        }
        let Some(c) = perm_re().captures(stripped) else {
            continue;
        };
        let perm = c[1].as_bytes();
        if perm.len() < 10 {
            continue;
        }
        // Index layout: [0]=type, [1-3]=owner rwx, [4-6]=group rwx, [7-9]=other rwx.
        // Skip writable entries — the writable_file module handles those.
        let any_writable = perm[8] == b'w' || perm[5] == b'w';
        let other_readable = perm[7] == b'r';
        if other_readable && !any_writable {
            return true;
        }
    }
    false
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    if !shadow_readable(section_text) {
        return Vec::new();
    }
    vec![Finding {
        file: Some("/etc/shadow".to_string()),
        severity: "HIGH".to_string(),
        ftype: "shadow_readable".to_string(),
        verify: Some("cat /etc/shadow | head -3".to_string()),
        commands: vec![
            "cat /etc/shadow".to_string(),
            "cat /etc/shadow > /tmp/shadow.txt".to_string(),
            "john --wordlist=/usr/share/wordlists/rockyou.txt /tmp/shadow.txt".to_string(),
            "hashcat -m 1800 -a 0 /tmp/shadow.txt /usr/share/wordlists/rockyou.txt".to_string(),
        ],
        ..Default::default()
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_world_readable_shadow() {
        let text = "-rw-r--r-- 1 root shadow 1234 Jan 1 2024 /etc/shadow\n";
        assert!(shadow_readable(text));
        let fs = analyze(text);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].ftype, "shadow_readable");
        assert_eq!(fs[0].severity, "HIGH");
        assert!(fs[0].commands.iter().any(|c| c.starts_with("john")));
    }

    #[test]
    fn ignores_normal_and_writable() {
        assert!(!shadow_readable("-rw-r----- 1 root shadow 1234 Jan 1 /etc/shadow\n"));
        assert!(!shadow_readable("-rw-rw-rw- 1 root shadow 1234 Jan 1 /etc/shadow\n"));
        assert!(!shadow_readable("no shadow here"));
    }
}

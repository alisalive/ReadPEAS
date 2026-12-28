//! Detect readable SSH private keys from LinPEAS output.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

use crate::model::Finding;

fn ssh_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(/[^\s,;'"]*(?:id_rsa|id_ed25519|id_dsa|id_ecdsa)[^\s,;'"]*|/[^\s,;'"]+\.pem|/[^\s,;'"]+\.bak)"#,
        )
        .unwrap()
    })
}

const SKIP_PATH_PREFIXES: [&str; 9] = [
    "/etc/ssl/certs/",
    "/etc/ssl/private/",
    "/usr/share/ca-certificates/",
    "/usr/local/share/ca-certificates/",
    "/etc/pki/",
    "/usr/share/keyrings/",
    "/var/lib/apt/keyrings/",
    "/usr/share/doc/",
    "/usr/lib/",
];

fn ssh_key_basenames() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^id_(rsa|dsa|ecdsa|ed25519)(\.pub|\.bak|\.old|\.orig|\.pem)?$").unwrap()
    })
}

fn key_begin_unencrypted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)-----BEGIN\s+(?:RSA|EC|DSA)\s+PRIVATE KEY-----").unwrap()
    })
}

fn key_begin_possibly_encrypted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)-----BEGIN\s+(?:OPENSSH|ENCRYPTED)\s+PRIVATE KEY-----").unwrap()
    })
}

fn key_encrypted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)Proc-Type:\s*4,ENCRYPTED|-----BEGIN ENCRYPTED PRIVATE KEY-----").unwrap()
    })
}

/// Extract SSH private key paths and infer encryption status from content.
/// Returns (path, encrypted) where encrypted: None = unknown, Some(true/false).
pub fn parse_ssh_keys_section(section_text: &str) -> Vec<(String, Option<bool>)> {
    let mut results: Vec<(String, Option<bool>)> = Vec::new();

    let mut has_begin = false;
    let mut confirmed_encrypted: Option<bool> = None;

    for line in section_text.lines() {
        let stripped = line.trim();

        // "BEGIN RSA/EC/DSA PRIVATE KEY" (no ENCRYPTED word) = confirmed unencrypted
        if key_begin_unencrypted_re().is_match(stripped) {
            has_begin = true;
            confirmed_encrypted = Some(false);
        }
        // "BEGIN OPENSSH/ENCRYPTED PRIVATE KEY" — may be encrypted
        if key_begin_possibly_encrypted_re().is_match(stripped) {
            has_begin = true;
            if stripped.to_uppercase().contains("ENCRYPTED") {
                confirmed_encrypted = Some(true);
            }
        }
        if has_begin && key_encrypted_re().is_match(stripped) {
            confirmed_encrypted = Some(true);
        }

        for m in ssh_path_re().captures_iter(stripped) {
            let path = m[1]
                .trim_end_matches(['.', ',', ';', ':', '\'', '"', ')'])
                .to_string();
            if path.is_empty() || results.iter().any(|(p, _)| *p == path) {
                continue;
            }
            // Skip system CA certificate / keyring directories
            if SKIP_PATH_PREFIXES.iter().any(|pfx| path.starts_with(pfx)) {
                continue;
            }
            let name_lower = path
                .rsplit('/')
                .next()
                .unwrap_or(&path)
                .to_lowercase();
            let is_key_basename = ssh_key_basenames().is_match(&name_lower);
            let is_key = ["id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"]
                .iter()
                .any(|k| name_lower.contains(k));
            let is_bak = name_lower.contains(".bak");
            let is_pem = name_lower.ends_with(".pem");
            // A .pem file qualifies only if it has an SSH key basename or
            // "PRIVATE KEY" was seen in content above it.
            if is_pem && !is_key_basename && !has_begin {
                continue;
            }
            if !(is_key || is_bak || (is_pem && (is_key_basename || has_begin))) {
                continue;
            }
            results.push((path, confirmed_encrypted));
        }
    }

    results
}

pub fn generate_commands(path: &str, encrypted: Option<bool>) -> Vec<String> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let mut cmds = vec![
        format!("cat {path}"),
        "# Transfer to attacker machine, then:".to_string(),
        format!("chmod 600 {fname}"),
    ];
    if encrypted == Some(true) {
        cmds.push(format!("ssh2john {fname} > hash.txt"));
        cmds.push("john hash.txt --wordlist=/usr/share/wordlists/rockyou.txt".to_string());
        cmds.push(format!("ssh -i {fname} <user>@<target>"));
    } else {
        cmds.push(format!("ssh -i {fname} <user>@<target>"));
        cmds.push(format!("# Or: ssh -i {fname} root@<target>"));
    }
    cmds
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    parse_ssh_keys_section(section_text)
        .into_iter()
        .map(|(path, encrypted)| Finding {
            key_path: Some(path.clone()),
            severity: if encrypted == Some(false) {
                "CRITICAL"
            } else {
                "HIGH"
            }
            .to_string(),
            ftype: "ssh_keys".to_string(),
            encrypted: Some(match encrypted {
                Some(b) => Value::Bool(b),
                None => Value::Null,
            }),
            commands: generate_commands(&path, encrypted),
            ..Default::default()
        })
        .collect()
}

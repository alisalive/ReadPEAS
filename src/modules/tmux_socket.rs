//! Detect accessible root tmux sockets from LinPEAS process output.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::Finding;

fn tmux_root_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)root\s+\d+.*?tmux\S*\s+.*?-S\s+(/\S+)").unwrap())
}

const WRITABLE_KEYWORDS: [&str; 5] = ["writable", "srwxrwx", "srw-rw-", "srwrw", "rw-rw-"];

/// Extract root tmux socket paths and check if they appear writable.
pub fn parse_tmux_section(section_text: &str) -> Vec<(String, bool)> {
    let mut sockets: Vec<(String, bool)> = Vec::new();

    for m in tmux_root_re().captures_iter(section_text) {
        let socket_path = m[1].to_string();
        if !sockets.iter().any(|(p, _)| *p == socket_path) {
            sockets.push((socket_path, false));
        }
    }

    // Cross-reference: check if socket path appears in a writable context.
    let chars: Vec<char> = section_text.chars().collect();
    for (socket_path, writable) in sockets.iter_mut() {
        let path_chars = socket_path.chars().count();
        for (byte_idx, _) in section_text.match_indices(socket_path.as_str()) {
            let start_char = section_text[..byte_idx].chars().count();
            let end_char = start_char + path_chars;
            let s = start_char.saturating_sub(30);
            let e = (end_char + 60).min(chars.len());
            let ctx: String = chars[s..e].iter().collect::<String>().to_lowercase();
            if WRITABLE_KEYWORDS.iter().any(|kw| ctx.contains(kw)) {
                *writable = true;
                break;
            }
        }
    }

    sockets
}

pub fn generate_commands(socket_path: &str) -> Vec<String> {
    vec![
        format!("ls -la {socket_path}  # verify permissions"),
        format!("tmux -S {socket_path} attach -t 0"),
        "# You land directly in root's running shell".to_string(),
    ]
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    parse_tmux_section(section_text)
        .into_iter()
        .map(|(socket_path, writable)| Finding {
            severity: if writable { "CRITICAL" } else { "HIGH" }.to_string(),
            ftype: "tmux_socket".to_string(),
            description: Some("root tmux session with accessible socket".to_string()),
            commands: generate_commands(&socket_path),
            socket_path: Some(socket_path),
            ..Default::default()
        })
        .collect()
}

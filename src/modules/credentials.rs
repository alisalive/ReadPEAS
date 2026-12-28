//! Extract credentials/passwords found by LinPEAS in various sections.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::Finding;

fn patterns() -> &'static [Regex; 6] {
    static RES: OnceLock<[Regex; 6]> = OnceLock::new();
    RES.get_or_init(|| {
        [
            // password = value / password: value (generic)
            Regex::new(r##"(?i)\bpassw(?:or)?d\s*[=:]\s*['"]?([^\s'"#;,]{3,})['"]?"##).unwrap(),
            // DB_PASSWORD=value / DB_PASS=value
            Regex::new(r##"(?i)\bDB_PASS(?:WORD)?\s*[=:]\s*['"]?([^\s'"#;,]{3,})['"]?"##).unwrap(),
            // PHP define('DB_PASSWORD', 'value') or define("DB_PASS", "value")
            Regex::new(r##"(?i)define\s*\(\s*['"](?:DB_)?PASS(?:WORD)?['"],\s*['"]([^'"]{3,})['"]"##).unwrap(),
            // mysql -u user -pPASSWORD (password immediately after -p with no space)
            Regex::new(r"\bmysql\b.*?-p([A-Za-z0-9!@#$%^&*()\-_+={}\[\]]{3,})").unwrap(),
            // SECRET_KEY = value / API_KEY: value
            Regex::new(r##"(?i)\b(?:SECRET|API)_(?:KEY|TOKEN)\s*[=:]\s*['"]?([^\s'"#;,]{6,})['"]?"##).unwrap(),
            // Ansible Vault hash: $ANSIBLE_VAULT;1.1;AES256
            Regex::new(r"(\$ANSIBLE_VAULT;[\d.]+;AES\d+)").unwrap(),
        ]
    })
}

fn cloud_cred_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(/[^\s]+(?:\.aws/credentials|\.config/gcloud/[^\s]*))").unwrap()
    })
}

fn skip_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:#|//|;|https?://|\$\s+|echo\s+|cat\s+|grep\s+)").unwrap()
    })
}

/// Values to reject (common placeholders, empty strings, single-word non-secrets).
const PLACEHOLDER_VALUES: [&str; 42] = [
    "password",
    "passwd",
    "pass",
    "changeme",
    "change_me",
    "secret",
    "your_password",
    "your-password",
    "your_pass",
    "example",
    "placeholder",
    "xxx",
    "yyy",
    "zzz",
    "none",
    "null",
    "true",
    "false",
    "undefined",
    "1",
    "0",
    "yes",
    "no",
    "test",
    "demo",
    "sample",
    "foobar",
    "foo",
    "bar",
    "admin",
    "root",
    "user",
    "login",
    "password123",
    "123456",
    "qwerty",
    "default",
    "empty",
    "blank",
    "notset",
    "n/a",
    "na",
];

/// Tokens that appear in package manager output — never real credentials.
const CREDENTIAL_BLACKLIST: [&str; 25] = [
    "amd64",
    "i386",
    "arm64",
    "armhf",
    "armel",
    "x86_64",
    "configure",
    "configured",
    "install",
    "installed",
    "unpacked",
    "status",
    "upgrade",
    "remove",
    "purge",
    "half-configured",
    "half-installed",
    "error",
    "warning",
    "info",
    "debug",
    "description",
    "version",
    "release",
    "package",
];

fn is_placeholder(value: &str) -> bool {
    let stripped = value.trim_matches(|c| c == '\'' || c == '"').to_lowercase();
    if stripped.is_empty() || stripped.chars().count() < 3 {
        return true;
    }
    if PLACEHOLDER_VALUES.contains(&stripped.as_str()) {
        return true;
    }
    if CREDENTIAL_BLACKLIST.contains(&stripped.as_str()) {
        return true;
    }
    // Pure numeric short values (e.g. "0", "1", "42") are not passwords
    if stripped.chars().all(|c| c.is_ascii_digit()) && stripped.chars().count() < 5 {
        return true;
    }
    // Looks like a variable reference: ${VAR} or $VAR or <placeholder>
    stripped.starts_with('$') || stripped.starts_with('<')
}

fn shorten(line: &str) -> String {
    let line = line.trim();
    if line.chars().count() > 60 {
        let prefix: String = line.chars().take(60).collect();
        format!("{prefix}...")
    } else {
        line.to_string()
    }
}

/// Extract (password_value, context_snippet) pairs from LinPEAS section text.
pub fn parse_credentials_section(section_text: &str) -> Vec<(String, String)> {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut seen_passwords: Vec<String> = Vec::new();

    for raw_line in section_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if skip_line_re().is_match(line) {
            continue;
        }
        // Skip lines sourced from package manager logs — never contain real passwords
        let line_prefix = line.split(':').next().unwrap_or("");
        if line_prefix.starts_with("/var/log/dpkg") || line_prefix.starts_with("/var/log/apt") {
            continue;
        }

        // Cloud credential file paths (bypass placeholder filter)
        if let Some(cm) = cloud_cred_re().captures(line) {
            let value = cm[1].to_string();
            if !seen_passwords.contains(&value) {
                seen_passwords.push(value.clone());
                results.push((value, shorten(line)));
            }
        }

        for pattern in patterns() {
            for m in pattern.captures_iter(line) {
                let value = m[1].trim_matches(|c| c == '\'' || c == '"').to_string();
                // Ansible vault hashes bypass the placeholder filter
                if !value.starts_with("$ANSIBLE_VAULT;") && is_placeholder(&value) {
                    continue;
                }
                if seen_passwords.contains(&value) {
                    continue;
                }
                seen_passwords.push(value.clone());
                results.push((value, shorten(line)));
            }
        }
    }

    results
}

pub fn generate_commands(password: &str) -> Vec<String> {
    if password.starts_with("$ANSIBLE_VAULT;") {
        return vec![
            "# Ansible Vault encrypted secret found:".to_string(),
            "# Save the vault content to vault.txt then crack:".to_string(),
            "ansible2john vault.txt > hash.txt".to_string(),
            "john hash.txt --wordlist=/usr/share/wordlists/rockyou.txt".to_string(),
            format!("# Try credential reuse: su - <user>  |  password: {password}"),
            "# Or: ssh <user>@LHOST  with above password".to_string(),
        ];
    }
    vec![
        format!("su root  # try password: {password}"),
        format!("su $(whoami)  # try password: {password}"),
        format!("ssh root@localhost  # try password: {password}"),
        format!("ssh $(whoami)@localhost  # try password: {password}"),
        format!("# Try credential reuse: su - <user>  |  password: {password}"),
        "# Or: ssh <user>@LHOST  with above password".to_string(),
    ]
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    parse_credentials_section(section_text)
        .into_iter()
        .map(|(password, context)| Finding {
            password: Some(password.clone()),
            context: Some(context),
            severity: "HIGH".to_string(),
            ftype: "credential".to_string(),
            commands: generate_commands(&password),
            ..Default::default()
        })
        .collect()
}

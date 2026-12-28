//! Write findings to a Markdown report file.

use serde_json::Value;

use crate::model::{ExtractResult, Finding};
use crate::postprocess::redact_result;
use crate::util::{fs_basename, python_repr, sanitize_markdown};

const SEVERITY_ORDER: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

fn s(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("")
}

fn finding_md_title(f: &Finding) -> String {
    let ftype = f.ftype.as_str();
    match ftype {
        "sudo" | "suid" | "capabilities" => {
            let mut title = format!("{ftype} — {} ({})", s(&f.binary), s(&f.full_path));
            if let Some(caps) = &f.caps {
                if !caps.is_empty() {
                    title.push_str(&format!(" [{caps}]"));
                }
            }
            title
        }
        "cron" | "writable_cron" => format!(
            "{ftype} — {} (every: {}, run_as: {})",
            s(&f.script),
            s(&f.schedule),
            s(&f.run_as)
        ),
        "writable_file" => format!("{ftype} — {}", s(&f.file)),
        "ld_preload" => format!(
            "{ftype} — {} (via: {})",
            s(&f.env_var),
            s(&f.sudo_command)
        ),
        "nfs" => format!("{ftype} — {} (no_root_squash)", s(&f.export_path)),
        "path_hijack" => format!("{ftype} — {}", s(&f.writable_dir)),
        "group" => format!("{ftype} — {}  {}", s(&f.group), s(&f.description)),
        "credential" => format!("{ftype} — {}", python_repr(s(&f.password))),
        "wildcard_injection" => format!("{ftype} — {} (tar wildcard in cron)", s(&f.script)),
        "systemd_service" => format!("{ftype} — {}", s(&f.service_path)),
        "logrotate" => format!("{ftype} — {} (logrotten)", s(&f.log_path)),
        "mysql_udf" => format!("{ftype} — mysqld running as root (UDF injection)"),
        "docker_sock" => format!("{ftype} — /var/run/docker.sock (writable)"),
        "motd_writable" => format!("{ftype} — {} (runs as root on SSH login)", s(&f.motd_path)),
        "lxd_group" | "docker_group" => format!("{ftype} — {}", s(&f.description)),
        "tmux_socket" => format!("{ftype} — {} (root tmux socket)", s(&f.socket_path)),
        "service_binary" => format!("{ftype} — {} (writable service binary)", s(&f.binary_path)),
        "ssh_keys" => {
            let enc = match f.encrypted.as_ref() {
                Some(Value::Bool(false)) => "unencrypted",
                Some(Value::Bool(true)) => "encrypted",
                _ => "unknown encryption",
            };
            format!("{ftype} — {} ({enc})", s(&f.key_path))
        }
        "screen_exploit" => format!("{ftype} — {} (EDB-41154)", s(&f.binary_path)),
        "writable_cron_d" => format!("{ftype} — {} (writable cron.d file)", s(&f.cron_path)),
        "writable_exec_script" => format!(
            "{ftype} — {} (group-writable executable script)",
            s(&f.script_path)
        ),
        "sudo_not_root_bypass" => format!(
            "{ftype} — {} ({}) [{}]",
            s(&f.binary),
            s(&f.full_path),
            s(&f.cve)
        ),
        "kernel_exploit" => format!("{ftype} — {} ({})", s(&f.name), s(&f.cve)),
        _ => format!(
            "{ftype} — {}",
            if f.full_path.is_some() {
                s(&f.full_path)
            } else {
                s(&f.file)
            }
        ),
    }
}

/// Write findings to a Markdown report file in the current directory.
/// Returns the name of the created file.
pub fn write_markdown(result: &ExtractResult, input_file: Option<&str>) -> std::io::Result<String> {
    write_markdown_opts(result, input_file, false)
}

/// Like `write_markdown` with optional secret redaction (v2).
pub fn write_markdown_opts(
    result: &ExtractResult,
    input_file: Option<&str>,
    redact: bool,
) -> std::io::Result<String> {
    let mut redacted_result;
    let result: &ExtractResult = if redact {
        redacted_result = result.clone();
        redact_result(&mut redacted_result);
        &redacted_result
    } else {
        result
    };
    let file_name = match input_file {
        Some(p) => fs_basename(p).to_string(),
        None => "stdin".to_string(),
    };
    let stem = match file_name.rfind('.') {
        Some(i) if i > 0 => &file_name[..i],
        _ => file_name.as_str(),
    };
    let md_name = format!("{stem}.md");

    let mut lines: Vec<String> = Vec::new();
    lines.push("# ReadPEAS Report".to_string());
    lines.push(format!(
        "**File:** {file_name}  **OS:** {}  **Total:** {} findings",
        result.os, result.total
    ));
    if result.coverage.modules_total > 0 {
        lines.push(format!(
            "**Coverage:** {}/{} modules matched, {} section(s) parsed{}",
            result.coverage.modules_matched,
            result.coverage.modules_total,
            result.coverage.sections_parsed,
            if result.coverage.truncated_suspicion {
                " — ⚠ no LinPEAS section headers recognized (truncated / reformatted dump?)"
            } else {
                ""
            }
        ));
    }
    lines.push(String::new());

    for sev in SEVERITY_ORDER {
        let grp: Vec<&Finding> = result
            .findings
            .iter()
            .filter(|f| f.severity == sev)
            .collect();
        if grp.is_empty() {
            continue;
        }
        lines.push(format!("## {sev}"));
        lines.push(String::new());
        for f in grp {
            let title = finding_md_title(f);
            lines.push(format!("### {}", sanitize_markdown(&title)));
            let mut meta: Vec<String> = Vec::new();
            if let Some(c) = &f.certainty {
                meta.push(format!("Certainty: `{c}`"));
            }
            if let Some(m) = &f.mitre_attack {
                meta.push(format!("MITRE: `{m}`"));
            }
            if let Some(c) = &f.cis_control {
                meta.push(format!("CIS: {c}"));
            }
            if !meta.is_empty() {
                lines.push(sanitize_markdown(&meta.join(" · ")));
            }
            if let Some(eff) = &f.effect {
                lines.push(format!("**Effect:** {}", sanitize_markdown(eff)));
            }
            if let Some(verify) = &f.verify {
                lines.push(format!("**Verify:** `{}`", sanitize_markdown(verify)));
            }
            if let Some(note) = &f.note {
                if !note.is_empty() {
                    lines.push(format!("**Note:** {}", sanitize_markdown(note)));
                }
            }
            if !f.commands.is_empty() {
                lines.push("**Commands:**".to_string());
                lines.push("```".to_string());
                for cmd in &f.commands {
                    lines.push(sanitize_markdown(cmd));
                }
                lines.push("```".to_string());
            } else {
                lines.push("*No exploit commands found.*".to_string());
            }
            lines.push(String::new());
        }
    }

    let content = format!("{}\n", lines.join("\n"));
    std::fs::write(&md_name, content)?;
    Ok(md_name)
}

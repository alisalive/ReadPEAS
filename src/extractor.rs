//! Extract and prioritize privilege escalation findings from LinPEAS/WinPEAS output.

use crate::mapping::attach_mapping;
use crate::model::{Coverage, ExtractResult, Finding};
use crate::modules::{
    capabilities, credentials, cron, doas, docker_group, docker_sock, groups, kernel_exploit,
    ld_preload, logrotate, lxd_group, motd_writable, mysql_udf, nfs, path_hijack, pythonpath,
    screen_exploit, service_binary, shadow_readable, ssh_keys, sudo, sudo_cve, suid,
    systemd_service, tmux_socket, wildcard_injection, writable_cron, writable_cron_d,
    writable_exec_script, writable_passwd,
};
use crate::parser::parse;
use crate::priority::{attach_certainty, attach_primary_commands};

type Analyzer = fn(&str) -> Vec<Finding>;

/// (module name, analyzer, LinPEAS section-name keywords it handles).
fn module_sections() -> Vec<(&'static str, Analyzer, &'static [&'static str])> {
    vec![
        ("sudo", sudo::analyze as Analyzer, &["sudo"]),
        ("sudo_cve", sudo_cve::analyze, &["sudo version", "sudo"]),
        ("suid", suid::analyze, &["suid"]),
        ("capabilities", capabilities::analyze, &["capabilit"]),
        ("doas", doas::analyze, &["doas"]),
        ("cron", cron::analyze, &["cron", "timer"]),
        ("writable_cron", writable_cron::analyze, &["cron", "writable"]),
        (
            "writable_passwd",
            writable_passwd::analyze,
            &["passwd", "writable", "interesting files", "file permissions"],
        ),
        (
            "shadow_readable",
            shadow_readable::analyze,
            &["shadow", "readable", "interesting files", "credentials", "password"],
        ),
        ("path_hijack", path_hijack::analyze, &["path", "environment"]),
        ("groups", groups::analyze, &["my user", "all users", "group"]),
        (
            "pythonpath",
            pythonpath::analyze,
            &["python", "path", "environment", "sudo"],
        ),
        (
            "ld_preload",
            ld_preload::analyze,
            &["ld.so", "preload", "misconfig", "sudo"],
        ),
        (
            "nfs",
            nfs::analyze,
            &["nfs", "mount", "file-system", "exports", "no_root_squash"],
        ),
        (
            "systemd_service",
            systemd_service::analyze,
            &["systemd path", "init", "rc.d", "writable", "timer"],
        ),
        (
            "logrotate",
            logrotate::analyze,
            &["logrotate", "logrotten", "writable log"],
        ),
        (
            "mysql_udf",
            mysql_udf::analyze,
            &["mysql", "sql", "database", "processes", "interesting processes"],
        ),
        (
            "docker_sock",
            docker_sock::analyze,
            &["docker", "container", "socket", "unix socket"],
        ),
        (
            "credentials",
            credentials::analyze,
            &[
                "password",
                "credential",
                "interesting files",
                "interesting file",
                "ssh files",
                "analyzing ssh",
                "searching ssl",
                "db/.sql",
                "history",
                "backup",
                "wordpress",
                "http conf",
                "analyzing",
            ],
        ),
        ("wildcard_injection", wildcard_injection::analyze, &["cron", "writable"]),
        (
            "motd_writable",
            motd_writable::analyze,
            &[
                "group writable",
                "interesting writable",
                "update-motd",
                "writable",
                "motd",
            ],
        ),
        (
            "lxd_group",
            lxd_group::analyze,
            &["my user", "all users", "interesting groups", "group"],
        ),
        (
            "docker_group",
            docker_group::analyze,
            &["my user", "all users", "interesting groups", "group"],
        ),
        (
            "tmux_socket",
            tmux_socket::analyze,
            &[
                "process",
                "running process",
                "tmux",
                "interesting writable",
                "writable",
            ],
        ),
        (
            "service_binary",
            service_binary::analyze,
            &["analyzing .service", "service file", "writable path", "systemd"],
        ),
        (
            "ssh_keys",
            ssh_keys::analyze,
            &["ssh", "key", "certificate", "ssl", "private"],
        ),
        ("screen_exploit", screen_exploit::analyze, &["suid"]),
        (
            "writable_cron_d",
            writable_cron_d::analyze,
            &["cron", "writable", "interesting files"],
        ),
        (
            "writable_exec_script",
            writable_exec_script::analyze,
            &[
                "group writable",
                "executable",
                "writable",
                "interesting writable",
                "added by user",
            ],
        ),
        (
            "kernel_exploit",
            kernel_exploit::analyze,
            &[
                "cve",
                "exploit suggester",
                "operative system",
                "sudo version",
                "suid",
            ],
        ),
    ]
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        "INFO" => 4,
        _ => 4,
    }
}

pub fn extract(raw_text: &str) -> ExtractResult {
    let parsed = parse(raw_text);
    let os_name = parsed.os;

    if os_name != "linux" {
        return ExtractResult {
            os: os_name,
            total: 0,
            findings: Vec::new(),
            error: Some("Only Linux supported currently".to_string()),
            schema_version: 2,
            tool_version: crate::VERSION.to_string(),
            ..Default::default()
        };
    }

    let mut findings: Vec<Finding> = Vec::new();
    let modules = module_sections();
    let modules_total = modules.len();
    let mut modules_matched = 0usize;
    let mut modules_without_section: Vec<String> = Vec::new();

    for (module_name, analyzer, keywords) in &modules {
        // Collect all sections whose name contains any keyword, then analyze combined.
        let matched_chunks: Vec<&str> = parsed
            .sections
            .iter()
            .filter(|(section_name, _)| {
                let lower = section_name.to_lowercase();
                keywords.iter().any(|kw| lower.contains(kw))
            })
            .map(|(_, content)| content.as_str())
            .collect();
        if matched_chunks.is_empty() {
            modules_without_section.push(module_name.to_string());
            continue;
        }
        modules_matched += 1;
        let combined = matched_chunks.join("\n");
        findings.extend(analyzer(&combined));
    }
    let sections_parsed = parsed.sections.len();

    // Suppress sudo finding when a pythonpath CRITICAL/HIGH covers the same binary.
    let pythonpath_binaries: Vec<String> = findings
        .iter()
        .filter(|f| f.ftype == "pythonpath")
        .filter_map(|f| f.full_path.clone())
        .collect();
    if !pythonpath_binaries.is_empty() {
        findings.retain(|f| {
            !(f.ftype == "sudo"
                && f.full_path
                    .as_ref()
                    .map(|p| pythonpath_binaries.contains(p))
                    .unwrap_or(false))
        });
    }

    // Suppress cron finding if a writable_cron finding exists for the same script.
    let writable_cron_scripts: Vec<String> = findings
        .iter()
        .filter(|f| f.ftype == "writable_cron")
        .filter_map(|f| f.script.clone())
        .collect();
    if !writable_cron_scripts.is_empty() {
        findings.retain(|f| {
            if f.ftype == "cron" {
                let first = f
                    .script
                    .as_deref()
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if writable_cron_scripts.iter().any(|s| s == first) {
                    return false;
                }
            }
            true
        });
    }

    // Suppress writable_exec_script if writable_cron already covers the same path.
    if !writable_cron_scripts.is_empty() {
        findings.retain(|f| {
            !(f.ftype == "writable_exec_script"
                && f.script_path
                    .as_ref()
                    .map(|p| writable_cron_scripts.contains(p))
                    .unwrap_or(false))
        });
    }

    // Suppress sudo_cve findings already reported by the kernel_exploit analyzer
    // (same CVE) and the CVE-2019-14287 version note when an explicit !root
    // sudoers bypass finding already exists.
    let kernel_cves: Vec<String> = findings
        .iter()
        .filter(|f| f.ftype == "kernel_exploit")
        .filter_map(|f| f.cve.clone())
        .collect();
    let has_not_root_bypass = findings.iter().any(|f| f.ftype == "sudo_not_root_bypass");
    findings.retain(|f| {
        if f.ftype != "sudo_cve" {
            return true;
        }
        if let Some(cve) = &f.cve {
            if kernel_cves.contains(cve) {
                return false;
            }
            if cve == "CVE-2019-14287" && has_not_root_bypass {
                return false;
            }
        }
        true
    });

    // Attach commands → certainty → taxonomy mapping, then rank:
    // certainty tier first, then severity, then module priority.
    attach_primary_commands(&mut findings);
    attach_certainty(&mut findings);
    attach_mapping(&mut findings);
    findings.sort_by_key(|f| {
        (
            crate::priority::certainty_rank(f.certainty.as_deref().unwrap_or("conditional")),
            severity_rank(&f.severity),
            module_rank_for(&f.ftype),
        )
    });

    let total = findings.len();
    let coverage = Coverage {
        sections_parsed,
        modules_total,
        modules_matched,
        modules_without_section,
        truncated_suspicion: sections_parsed == 0,
    };
    ExtractResult {
        os: os_name,
        total,
        findings,
        error: None,
        schema_version: 2,
        tool_version: crate::VERSION.to_string(),
        coverage,
        gtfobins: Some(crate::model::gtfobins_meta()),
        diff: None,
    }
}

fn module_rank_for(ftype: &str) -> usize {
    crate::priority::module_rank_pub(ftype)
}

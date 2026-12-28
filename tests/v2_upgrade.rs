//! ReadPEAS v2 upgrade tests: new vectors, certainty ranking, coverage,
//! redaction, diff, SARIF, CLI flags.

use readpeas::extractor::extract;
use readpeas::model::Finding;
use readpeas::postprocess::{compute_diff, redact_result};
use readpeas::priority::{certainty_rank, select_best};
use readpeas::sarif::to_sarif;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_readpeas")
}

fn sample(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("samples")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn section(name: &str, content: &str) -> String {
    format!("╔══════════╣ {name}\n{content}\n\n")
}

const SYNTHETIC: &str = "\
╔══════════╣ Sudo version
Sudo version 1.8.21p2
╔══════════╣ Interesting writable files owned by root
-rw-rw-rw- 1 root root 10 Jan 1 12:00 /etc/ld.so.preload
-rw-rw-rw- 1 root root 10 Jan 1 12:00 /root/.bashrc
-rw-rw-rw- 1 root root 10 Jan 1 12:00 /etc/sudoers.d
╔══════════╣ Interesting files
-rw-r--r-- 1 root shadow 1234 Jan 1 12:00 /etc/shadow
╔══════════╣ doas config
permit nopass jdoe as root
╔══════════╣ SUID
-rwxr-sr-x 1 root root 100 Jan 1 /usr/bin/python3
╔══════════╣ Sudo rules
(root) NOPASSWD: /usr/bin/tar -xf /tmp/backup.tar
(ALL) NOPASSWD: /usr/bin/vim
";

#[test]
fn synthetic_dump_detects_new_vectors_with_certainty_and_mapping() {
    let result = extract(SYNTHETIC);
    assert_eq!(result.schema_version, 2);
    assert_eq!(result.tool_version, "1.0.0");
    assert!(result.gtfobins.as_ref().unwrap().entries >= 400);
    assert!(!result.coverage.truncated_suspicion);
    assert!(result.coverage.sections_parsed >= 6);
    assert!(result.coverage.modules_matched >= 8);
    assert!(!result.coverage.modules_without_section.is_empty());

    let find = |ftype: &str, needle: &str| -> Vec<&Finding> {
        result
            .findings
            .iter()
            .filter(|f| f.ftype == ftype)
            .filter(|f| {
                f.identity().contains(needle)
                    || f.file.as_deref().unwrap_or("").contains(needle)
                    || f.cve.as_deref().unwrap_or("").contains(needle)
                    || f.binary.as_deref().unwrap_or("").contains(needle)
            })
            .collect()
    };

    // Sudo version CVEs (no [CVE-…] tag in this dump)
    let cves: Vec<&str> = result
        .findings
        .iter()
        .filter(|f| f.ftype == "sudo_cve")
        .filter_map(|f| f.cve.as_deref())
        .collect();
    assert!(cves.contains(&"CVE-2021-3156"));
    assert!(cves.contains(&"CVE-2019-14287"));
    assert!(cves.contains(&"CVE-2023-22809"));
    for f in result.findings.iter().filter(|f| f.ftype == "sudo_cve") {
        assert_eq!(f.certainty.as_deref(), Some("needs-check"));
        assert!(f.verify.is_some());
        assert!(f.mitre_attack.as_deref().unwrap().contains("T1548.003"));
        assert!(f.cis_control.is_some());
    }

    // writable ld.so.preload / /root/.bashrc / /etc/sudoers.d
    for path in ["/etc/ld.so.preload", "/root/.bashrc", "/etc/sudoers.d"] {
        let w = find("writable_file", path);
        assert_eq!(w.len(), 1, "writable_file for {path}");
        assert_eq!(w[0].severity, "CRITICAL");
        assert_eq!(w[0].certainty.as_deref(), Some("certain"));
        assert!(!w[0].commands.is_empty());
        assert!(w[0].verify.as_deref().unwrap().contains("ls -l"));
    }
    let preload = find("writable_file", "/etc/ld.so.preload");
    assert!(preload[0].commands[0].contains("/etc/ld.so.preload"));

    // readable /etc/shadow
    let shadow = find("shadow_readable", "");
    assert_eq!(shadow.len(), 1);
    assert_eq!(shadow[0].severity, "HIGH");
    assert_eq!(shadow[0].certainty.as_deref(), Some("conditional"));
    assert!(shadow[0].commands.iter().any(|c| c.contains("john")));

    // doas ALL rule
    let doas = find("doas", "");
    assert_eq!(doas.len(), 1);
    assert_eq!(doas[0].severity, "CRITICAL");
    assert!(doas[0].commands[0].contains("doas -u root /bin/sh"));
    assert_eq!(doas[0].certainty.as_deref(), Some("certain"));

    // setgid interpreter
    let sgid = find("setgid", "");
    assert_eq!(sgid.len(), 1);
    assert_eq!(sgid[0].severity, "LOW");
    assert_eq!(sgid[0].certainty.as_deref(), Some("needs-check"));

    // restricted tar args → INFO, unrestricted vim rule → CRITICAL certain
    let sudos: Vec<&Finding> = result.findings.iter().filter(|f| f.ftype == "sudo").collect();
    assert_eq!(sudos.len(), 2);
    let tar = sudos.iter().find(|f| f.binary.as_deref() == Some("tar")).unwrap();
    assert_eq!(tar.severity, "INFO");
    assert!(tar.commands.is_empty());
    assert!(tar.note.as_deref().unwrap().contains("restricts arguments"));
    let vim = sudos.iter().find(|f| f.binary.as_deref() == Some("vim")).unwrap();
    assert_eq!(vim.severity, "CRITICAL");
    assert_eq!(vim.certainty.as_deref(), Some("certain"));
    assert!(vim.primary_command.as_ref().unwrap()[0].contains("sudo /usr/bin/vim"));
}

#[test]
fn coverage_flags_truncated_or_foreign_input() {
    let result = extract("this is not a linpeas dump at all, just text\nno section headers here\n");
    assert_eq!(result.total, 0);
    assert_eq!(result.coverage.sections_parsed, 0);
    assert!(result.coverage.truncated_suspicion);
    assert_eq!(result.coverage.modules_matched, 0);
    assert_eq!(result.coverage.modules_total, 30);

    let raw = std::fs::read(sample("dogcat.txt")).unwrap();
    let result = extract(&readpeas::input::decode_input(raw));
    assert!(!result.coverage.truncated_suspicion);
    assert!(result.coverage.sections_parsed > 5);
    assert!(result.coverage.modules_matched > 5);
}

#[test]
fn certainty_tier_outranks_version_based_critical() {
    let text = format!(
        "{}{}{}",
        section("Sudo rules", "(ALL) NOPASSWD: /usr/bin/vim"),
        section("CVE-2022-0847", "[CVE-2022-0847] DirtyPipe kernel exploit"),
        section("Operative System", "Linux version 5.10.0 (x86_64)"),
    );
    let result = extract(&text);
    let kernel = result.findings.iter().find(|f| f.ftype == "kernel_exploit").unwrap();
    assert_eq!(kernel.severity, "CRITICAL");
    assert_eq!(kernel.certainty.as_deref(), Some("needs-check"));
    let sudo = result.findings.iter().find(|f| f.ftype == "sudo").unwrap();
    assert_eq!(sudo.certainty.as_deref(), Some("certain"));
    let (best, manual) = select_best(&result.findings);
    let best = best.expect("best finding");
    assert!(!manual);
    assert_eq!(best.ftype, "sudo", "certain sudo must outrank needs-check kernel CRITICAL");
    assert_eq!(certainty_rank("certain"), 0);
    assert!(certainty_rank("conditional") < certainty_rank("needs-check"));
}

#[test]
fn redaction_and_diff_helpers() {
    let raw = std::fs::read(sample("dogcat.txt")).unwrap();
    let mut result = extract(&readpeas::input::decode_input(raw));
    assert!(serde_json::to_string(&result).unwrap().contains("hunter2"));
    let n = redact_result(&mut result);
    assert_eq!(n, 1);
    let json = serde_json::to_string(&result).unwrap();
    assert!(!json.contains("hunter2"));
    assert!(json.contains("[REDACTED]"));

    let prev = extract("╔══════════╣ Sudo rules\n(ALL) NOPASSWD: /usr/bin/oldtool\n");
    let cur = extract("╔══════════╣ Sudo rules\n(ALL) NOPASSWD: /usr/bin/newtool\n");
    let diff = compute_diff(&prev, &cur, "prev.json");
    assert_eq!(diff.new_findings.len(), 1);
    assert!(diff.new_findings[0].contains("newtool"));
    assert_eq!(diff.resolved.len(), 1);
    assert!(diff.resolved[0].contains("oldtool"));
    assert_eq!(diff.persisting, 0);
}

#[test]
fn sarif_export_contains_levels_and_properties() {
    let raw = std::fs::read(sample("lp_fowsniff.txt")).unwrap();
    let result = extract(&readpeas::input::decode_input(raw));
    let sarif = to_sarif(&result);
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), result.findings.len());
    let sudo = results
        .iter()
        .find(|r| r["ruleId"] == "READPEAS-SUDO")
        .expect("sudo result");
    assert_eq!(sudo["level"], "error");
    assert_eq!(sudo["properties"]["certainty"], "certain");
    assert!(sudo["message"]["text"].as_str().unwrap().contains("sudo /usr/bin/vim"));
}

#[test]
fn cli_redact_diff_sarif_certainty_failon() {
    // --redact masks the credential password in JSON output
    let out = Command::new(bin())
        .args([&sample("dogcat.txt"), "-o", "json", "--redact"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("hunter2"));
    assert!(stdout.contains("[REDACTED]"));
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["gtfobins"]["entries"], 426);
    assert!(v["coverage"]["modules_total"].as_u64().unwrap() >= 30);

    // without --redact the password is still shown (exam loot)
    let out = Command::new(bin())
        .args([&sample("dogcat.txt"), "-o", "json"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("hunter2"));

    // -o sarif
    let out = Command::new(bin())
        .args([&sample("lp_fowsniff.txt"), "-o", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    // --certainty filters
    let out = Command::new(bin())
        .args([&sample("lp_fowsniff.txt"), "-o", "json", "--certainty", "certain"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["total"].as_u64().unwrap() >= 1);
    for f in v["findings"].as_array().unwrap() {
        assert_eq!(f["certainty"], "certain");
    }

    // --fail-on: lp_fowsniff has CRITICAL → exit 3; dirtypipe_patched → exit 0
    let out = Command::new(bin())
        .args([&sample("lp_fowsniff.txt"), "--fail-on", "critical", "--tldr"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("FAIL-ON"));
    let out = Command::new(bin())
        .args([&sample("dirtypipe_patched.txt"), "--fail-on", "critical", "--tldr"])
        .output()
        .unwrap();
    assert!(out.status.success(), "dirtypipe_patched has no CRITICAL finding → exit 0");
    let out = Command::new(bin())
        .args([&sample("lp_fowsniff.txt"), "--fail-on", "bogus"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // --diff against a previous JSON file
    let dir = std::env::temp_dir().join(format!("readpeas_v2_diff_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let prev_path = dir.join("prev.json");
    let out = Command::new(bin())
        .args([&sample("dogcat.txt"), "-o", "json"])
        .output()
        .unwrap();
    std::fs::write(&prev_path, &out.stdout).unwrap();
    let out = Command::new(bin())
        .args([
            &sample("lp_fowsniff.txt"),
            "-o",
            "json",
            "--diff",
            prev_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let diff = &v["diff"];
    assert_eq!(diff["previous"], prev_path.to_str().unwrap());
    assert!(!diff["new_findings"].as_array().unwrap().is_empty());
    assert!(!diff["resolved"].as_array().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);

    // --all shows certainty + MITRE metadata lines
    let out = Command::new(bin())
        .args([&sample("lp_fowsniff.txt"), "--all"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("certainty: certain"), "stdout: {stdout}");
    assert!(stdout.contains("MITRE: T1548.003"), "stdout: {stdout}");
    assert!(stdout.contains("Coverage:"), "stdout: {stdout}");
}

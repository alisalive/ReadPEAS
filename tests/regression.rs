//! Regression tests ported from the original Python suite: verify expected
//! finding counts and severities for all sample files.

use readpeas::extractor::extract;
use readpeas::input::decode_input;
use std::fs;
use std::path::PathBuf;

/// (filename, expected_total, has_critical)
const SAMPLES: &[(&str, usize, bool)] = &[
    ("vulnbox.txt", 34, true),
    // v2 upgrade: +2 sudo_cve findings (sudo 1.8.31: CVE-2021-3156, CVE-2023-22809)
    ("overpass3.txt", 17, true),
    ("watcher.txt", 13, true),
    ("dogcat.txt", 9, true),
    ("plotted.txt", 8, true),
    // v2: +3 sudo_cve findings (sudo 1.8.16)
    ("rootme.txt", 13, true),
    // v2: +3 sudo_cve findings (sudo 1.8.31)
    ("lazyadmin.txt", 9, true),
    // v2: +3 sudo_cve findings (sudo 1.8.21p2)
    ("simplectf.txt", 8, true),
    ("anonymous.txt", 12, true),
    ("startup.txt", 10, true),
    ("brooklyn99.txt", 8, true),
    ("bountyhacker.txt", 9, true),
    ("internal.txt", 11, true),
    ("skynet.txt", 12, false),
    ("gamingserver.txt", 12, true),
    // v2: +2 sudo_cve findings (sudo 1.8.31)
    ("ohmywebserver.txt", 8, true),
    ("road.txt", 9, true),
    ("chillhack.txt", 10, true),
    ("kenobi.txt", 12, false),
    // New module regression samples
    ("motd_writable.txt", 2, true),
    ("lxd_group.txt", 1, true),
    ("docker_group.txt", 1, true),
    ("tmux_socket.txt", 1, true),
    ("service_binary.txt", 1, false),
    ("ssh_keys.txt", 2, false),
    ("screen_exploit.txt", 2, true),
    ("writable_cron_d.txt", 1, true),
    ("interpreter_caps.txt", 1, true),
    ("disk_group.txt", 1, true),
    ("writable_exec_script.txt", 1, false),
    ("lp_fowsniff.txt", 5, true),
    // v2: +2 sudo_cve findings (sudo 1.8.15)
    ("year_of_rabbit_sudo.txt", 3, true),
    ("dirtypipe_vulnerable.txt", 1, true),
    ("dirtypipe_patched.txt", 1, false),
];

fn load(filename: &str) -> String {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("samples")
        .join(filename);
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    decode_input(bytes)
}

#[test]
fn finding_count() {
    for (filename, expected_total, _) in SAMPLES {
        let result = extract(&load(filename));
        assert_eq!(
            result.total, *expected_total,
            "{filename}: expected {expected_total} findings, got {}",
            result.total
        );
    }
}

#[test]
fn has_critical_finding() {
    for (filename, _, has_critical) in SAMPLES {
        let result = extract(&load(filename));
        if *has_critical {
            assert!(
                result.findings.iter().any(|f| f.severity == "CRITICAL"),
                "{filename}: expected at least one CRITICAL finding"
            );
        }
    }
}

#[test]
fn findings_sorted_by_certainty_then_severity() {
    // v2 ranking: certain-and-runnable first, then conditional, then needs-check;
    // within a certainty tier, by severity.
    fn sev_order(sev: &str) -> i32 {
        match sev {
            "CRITICAL" => 0,
            "HIGH" => 1,
            "MEDIUM" => 2,
            "LOW" => 3,
            "INFO" => 4,
            _ => 99,
        }
    }
    for (filename, _, _) in SAMPLES {
        let result = extract(&load(filename));
        let ranks: Vec<(usize, i32)> = result
            .findings
            .iter()
            .map(|f| {
                (
                    readpeas::priority::certainty_rank(f.certainty.as_deref().unwrap_or("conditional")),
                    sev_order(&f.severity),
                )
            })
            .collect();
        let mut sorted = ranks.clone();
        sorted.sort();
        assert_eq!(
            ranks, sorted,
            "{filename}: findings are not sorted by (certainty, severity)"
        );
    }
}

#[test]
fn lp_fowsniff_real_output() {
    // End-to-end test on expanded Fowsniff sample — guards against known false positives.
    let result = extract(&load("lp_fowsniff.txt"));
    let blob = serde_json::to_string(&result.findings).unwrap();

    // cube.sh MUST be detected
    assert!(blob.contains("/opt/cube/cube.sh"), "cube.sh privesc missed");

    // CA certs must NEVER be flagged as ssh keys
    assert!(
        !blob.contains("/etc/ssl/certs/"),
        "CA cert false positive in ssh_keys"
    );

    // SGID-only binaries must NOT appear as SUID findings
    for sgid in [
        "unix_chkpwd",
        "postdrop",
        "postqueue",
        "wall",
        "dotlockfile",
        "bsd-write",
        "mutt_dotlock",
    ] {
        assert!(!blob.contains(sgid), "SGID false positive: {sgid}");
    }

    // dpkg log token must not be a credential
    assert!(!blob.contains("'amd64'"), "dpkg amd64 false positive");
}

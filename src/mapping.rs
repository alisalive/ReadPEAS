//! MITRE ATT&CK + CIS Controls v8 mapping per finding type (v2).
//!
//! These are coarse, well-known taxonomy anchors for reporting, not a formal
//! assessment methodology. CIS references use the generic CIS Controls v8
//! wording (implementations are distro-benchmark specific).

use crate::model::Finding;

/// MITRE ATT&CK technique for a finding type.
pub fn mitre_attack(ftype: &str) -> Option<&'static str> {
    match ftype {
        "sudo" | "sudo_not_root_bypass" | "sudo_cve" => {
            Some("T1548.003 - Sudo and Sudo Caching")
        }
        "doas" => Some("T1548 - Abuse Elevation Control Mechanism"),
        "suid" | "setgid" | "screen_exploit" => Some("T1548.001 - Setuid and Setgid"),
        "capabilities" => Some("T1548 - Abuse Elevation Control Mechanism"),
        "kernel_exploit" => Some("T1068 - Exploitation for Privilege Escalation"),
        "docker_group" | "docker_sock" | "lxd_group" => Some("T1611 - Escape to Host"),
        "cron" | "writable_cron" | "writable_cron_d" | "wildcard_injection" => {
            Some("T1053.003 - Cron")
        }
        "motd_writable" => Some("T1546 - Event Triggered Execution"),
        "systemd_service" | "service_binary" => Some("T1543.002 - Systemd Service"),
        "logrotate" => Some("T1053 - Scheduled Task/Job"),
        "mysql_udf" => Some("T1059 - Command and Scripting Interpreter"),
        "ld_preload" | "pythonpath" => Some("T1574.006 - Dynamic Linker Hijacking"),
        "path_hijack" => Some("T1574.007 - Path Interception by PATH Environment Variable"),
        "nfs" => Some("T1021 - Remote Services"),
        "ssh_keys" | "credential" | "shadow_readable" => {
            Some("T1552.001 - Credentials In Files")
        }
        "tmux_socket" => Some("T1059 - Command and Scripting Interpreter"),
        "writable_file" => Some("T1548 - Abuse Elevation Control Mechanism"),
        "group" => Some("T1078 - Valid Accounts"),
        _ => None,
    }
}

/// Related CIS Controls v8 safeguard (generic wording).
pub fn cis_control(ftype: &str) -> Option<&'static str> {
    match ftype {
        "sudo" | "sudo_not_root_bypass" | "sudo_cve" | "doas" | "suid" | "setgid"
        | "capabilities" | "writable_file" | "ld_preload" | "pythonpath" | "path_hijack"
        | "group" => Some("CIS Control 5.4 - Restrict Administrator Privileges to Dedicated Administrator Accounts"),
        "kernel_exploit" => Some("CIS Control 7.3 - Perform Automated Operating System Patch Management"),
        "credential" | "ssh_keys" | "shadow_readable" => {
            Some("CIS Control 5.2 - Use Unique Passwords")
        }
        "cron" | "writable_cron" | "writable_cron_d" | "wildcard_injection" | "motd_writable"
        | "systemd_service" | "service_binary" | "logrotate" | "mysql_udf" | "tmux_socket"
        | "screen_exploit" | "nfs" => Some("CIS Control 4.1 - Establish and Maintain a Secure Configuration Process"),
        "docker_group" | "docker_sock" | "lxd_group" => {
            Some("CIS Control 4.8 - Uninstall or Disable Unnecessary Services")
        }
        _ => None,
    }
}

/// Attach MITRE ATT&CK / CIS labels to findings that don't have them yet.
pub fn attach_mapping(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if f.mitre_attack.is_none() {
            f.mitre_attack = mitre_attack(&f.ftype).map(|s| s.to_string());
        }
        if f.cis_control.is_none() {
            f.cis_control = cis_control(&f.ftype).map(|s| s.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_covers_all_known_types() {
        for t in [
            "sudo", "suid", "capabilities", "kernel_exploit", "cron", "writable_file",
            "credential", "ssh_keys", "docker_sock", "doas", "sudo_cve",
            "shadow_readable", "setgid", "ld_preload",
        ] {
            assert!(mitre_attack(t).is_some(), "no ATT&CK mapping for {t}");
            assert!(cis_control(t).is_some(), "no CIS mapping for {t}");
        }
        assert!(mitre_attack("unknown_type").is_none());
    }

    #[test]
    fn attach_sets_fields_without_overwriting() {
        let a = Finding::new("sudo", "CRITICAL", vec![]);
        let mut b = Finding::new("suid", "HIGH", vec![]);
        b.mitre_attack = Some("custom".into());
        attach_mapping(&mut [a.clone(), b.clone()]);
        let mut list = vec![a.clone(), b.clone()];
        attach_mapping(&mut list);
        assert!(list[0].mitre_attack.as_deref().unwrap().contains("T1548.003"));
        assert!(list[0].cis_control.is_some());
        assert_eq!(list[1].mitre_attack.as_deref(), Some("custom"));
        // idempotent
        let before = serde_json::to_value(&list).unwrap();
        attach_mapping(&mut list);
        assert_eq!(before, serde_json::to_value(&list).unwrap());
        let _ = a;
    }
}

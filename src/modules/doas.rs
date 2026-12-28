//! OpenBSD `doas` configuration analysis (v2).
//!
//! LinPEAS dumps rarely include `/etc/doas.conf`; when the dump contains
//! `permit ...` lines from that file they are parsed like sudoers rules.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::{lookup_sudo, Finding};
use crate::modules::sudo::{command_args_compatible, is_interactive_binary};
use crate::util::{basename, normalize_binary_name, split_ws_once};

fn permit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*permit\s+(?P<rest>.+?)\s*$").unwrap())
}

#[derive(Clone, Debug, PartialEq)]
pub struct DoasRule {
    pub nopass: bool,
    pub target: String,
    pub command: Option<String>,
    pub args: String,
}

fn parse_rule(rest: &str) -> Option<DoasRule> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0usize;
    let mut nopass = false;
    if tokens.get(i).map(|t| t.eq_ignore_ascii_case("nopass")).unwrap_or(false) {
        nopass = true;
        i += 1;
    }
    // Skip options like keepenv / setenv / persist.
    while let Some(tok) = tokens.get(i) {
        if matches!(
            tok.to_ascii_lowercase().as_str(),
            "keepenv" | "setenv" | "persist" | "nolog"
        ) {
            i += 1;
        } else {
            break;
        }
    }
    if i >= tokens.len() {
        return None;
    }
    i += 1; // user / :group / * — not needed for the finding
    let mut target = "root".to_string();
    let mut command: Option<String> = None;
    let mut args = String::new();
    while i < tokens.len() {
        match tokens[i].to_ascii_lowercase().as_str() {
            "as" => {
                if let Some(t) = tokens.get(i + 1) {
                    target = t.to_string();
                }
                i += 2;
            }
            "cmd" => {
                command = tokens.get(i + 1).map(|s| s.to_string());
                args = tokens[i + 2..].join(" ");
                break;
            }
            "args" => {
                args = tokens[i + 1..].join(" ");
                break;
            }
            _ => i += 1,
        }
    }
    Some(DoasRule {
        nopass,
        target,
        command,
        args,
    })
}

pub fn analyze(section_text: &str) -> Vec<Finding> {
    // Called only with sections whose name matched "doas", so the content is
    // the rule lines themselves (no need to re-check the section name).
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in section_text.lines() {
        let Some(caps) = permit_re().captures(line) else {
            continue;
        };
        let Some(rule) = parse_rule(&caps["rest"]) else {
            continue;
        };
        let key = format!("{}|{:?}|{}|{}", rule.target, rule.command, rule.args, rule.nopass);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);

        match &rule.command {
            None => {
                findings.push(Finding {
                    binary: Some("ALL".to_string()),
                    full_path: Some("ALL".to_string()),
                    severity: if rule.nopass { "CRITICAL" } else { "HIGH" }.to_string(),
                    ftype: "doas".to_string(),
                    nopasswd: Some(rule.nopass),
                    commands: vec![
                        format!("doas -u {} /bin/sh", rule.target),
                        format!("doas -u {} /bin/bash", rule.target),
                    ],
                    ..Default::default()
                });
            }
            Some(cmd) => {
                let name = basename(cmd).to_string();
                let mut commands: Vec<String> = Vec::new();
                let mut note: Option<String> = None;
                for candidate in normalize_binary_name(&name) {
                    let cmds = lookup_sudo(&candidate);
                    if cmds.is_empty() {
                        continue;
                    }
                    if rule.args.is_empty() {
                        commands = cmds
                            .iter()
                            .map(|c| {
                                let (first, rest) = split_ws_once(c);
                                if first == candidate {
                                    format!(
                                        "doas -u {} {}{}",
                                        rule.target,
                                        cmd,
                                        rest.map(|r| format!(" {r}")).unwrap_or_default()
                                    )
                                } else {
                                    format!("doas -u {} {c}", rule.target)
                                }
                            })
                            .collect();
                        break;
                    }
                    let compatible: Vec<String> = cmds
                        .iter()
                        .filter(|c| command_args_compatible(&rule.args, split_ws_once(c).1.unwrap_or("")))
                        .cloned()
                        .collect();
                    if !compatible.is_empty() {
                        commands = compatible
                            .iter()
                            .map(|c| {
                                let (first, rest) = split_ws_once(c);
                                if first == candidate {
                                    format!(
                                        "doas -u {} {}{}",
                                        rule.target,
                                        cmd,
                                        rest.map(|r| format!(" {r}")).unwrap_or_default()
                                    )
                                } else {
                                    format!("doas -u {} {c}", rule.target)
                                }
                            })
                            .collect();
                    } else if is_interactive_binary(&candidate) {
                        commands = cmds
                            .iter()
                            .map(|c| {
                                let (_, rest) = split_ws_once(c);
                                format!(
                                    "doas -u {} {}{}",
                                    rule.target,
                                    cmd,
                                    rest.map(|r| format!(" {r}")).unwrap_or_default()
                                )
                            })
                            .collect();
                        note = Some(format!(
                            "doas rule restricts arguments to '{}' — flags below may be refused; interactive escape may still work",
                            rule.args
                        ));
                    } else {
                        note = Some(format!(
                            "doas rule restricts arguments to '{}' — no GTFOBins command matches; not directly exploitable",
                            rule.args
                        ));
                    }
                    break;
                }
                let severity = if rule.nopass && !commands.is_empty() {
                    "CRITICAL"
                } else if !commands.is_empty() {
                    "HIGH"
                } else {
                    "INFO"
                };
                findings.push(Finding {
                    binary: Some(name),
                    full_path: Some(cmd.clone()),
                    severity: severity.to_string(),
                    ftype: "doas".to_string(),
                    nopasswd: Some(rule.nopass),
                    note,
                    commands,
                    ..Default::default()
                });
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rules_and_maps_to_gtfobins() {
        let text = "doas.conf:\npermit nopass jdoe as root\npermit nopass jdoe as root cmd /usr/bin/vim\npermit alice as root cmd /bin/cat args /var/log/auth.log\n";
        let fs = analyze(text);
        assert_eq!(fs.len(), 3);
        // ALL rule
        assert_eq!(fs[0].severity, "CRITICAL");
        assert_eq!(fs[0].commands[0], "doas -u root /bin/sh");
        // vim rule → GTFOBins sudo mapping
        assert_eq!(fs[1].severity, "CRITICAL");
        assert!(fs[1].commands[0].starts_with("doas -u root /usr/bin/vim"));
        // restricted cat args → INFO (GTFOBins cat needs file arg; here fixed path mismatch unless matched)
        assert_eq!(fs[2].severity, "INFO");
        assert!(fs[2].commands.is_empty());
        assert!(fs[2].note.as_deref().unwrap().contains("restricts arguments"));
    }

    #[test]
    fn ignores_non_permit_lines() {
        assert!(analyze("some normal text without rules").is_empty());
        let fs = analyze("permit nopass jdoe as root");
        assert_eq!(fs.len(), 1);
    }
}

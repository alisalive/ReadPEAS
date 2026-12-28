//! CLI post-processing helpers (v2): secret redaction and `--diff`.

use std::collections::HashSet;

use crate::model::{DiffSummary, ExtractResult, Finding};

/// Replace secret values found in credential findings (and any occurrence of
/// those secrets in commands/notes/descriptions) with `[REDACTED]`.
/// Returns the number of distinct secrets masked.
pub fn redact_result(result: &mut ExtractResult) -> usize {
    let mut secrets: Vec<String> = Vec::new();
    for f in &result.findings {
        if f.ftype == "credential" {
            if let Some(p) = &f.password {
                if !p.is_empty() && !secrets.contains(p) {
                    secrets.push(p.clone());
                }
            }
        }
    }
    let mask = |text: &str| -> String {
        let mut out = text.to_string();
        for s in &secrets {
            if !s.is_empty() && out.contains(s.as_str()) {
                out = out.replace(s.as_str(), "[REDACTED]");
            }
        }
        out
    };
    for f in result.findings.iter_mut() {
        if f.ftype == "credential" && f.password.is_some() {
            f.password = Some("[REDACTED]".to_string());
        }
        if let Some(p) = &f.password {
            if secrets.contains(p) {
                f.password = Some("[REDACTED]".to_string());
            }
        }
        for field in [
            f.note.as_mut(),
            f.description.as_mut(),
            f.effect.as_mut(),
            f.verify.as_mut(),
            f.context.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            *field = mask(field);
        }
        for cmd in f.commands.iter_mut() {
            *cmd = mask(cmd);
        }
        if let Some(cmds) = f.primary_command.as_mut() {
            for cmd in cmds.iter_mut() {
                *cmd = mask(cmd);
            }
        }
        if let Some(cmds) = f.other_commands.as_mut() {
            for cmd in cmds.iter_mut() {
                *cmd = mask(cmd);
            }
        }
    }
    secrets.len()
}

/// Compare current findings against a previous JSON result (identity =
/// `Finding::identity()`).
pub fn compute_diff(previous: &ExtractResult, current: &ExtractResult, previous_path: &str) -> DiffSummary {
    let prev_ids: HashSet<String> = previous.findings.iter().map(|f| f.identity()).collect();
    let cur_ids: HashSet<String> = current.findings.iter().map(|f| f.identity()).collect();

    let mut new_findings: Vec<String> = Vec::new();
    let mut persisting = 0usize;
    for f in &current.findings {
        let id = f.identity();
        if prev_ids.contains(&id) {
            persisting += 1;
        } else if !new_findings.contains(&f.label()) {
            new_findings.push(f.label());
        }
    }
    let mut resolved: Vec<String> = Vec::new();
    for f in &previous.findings {
        if !cur_ids.contains(&f.identity()) && !resolved.contains(&f.label()) {
            resolved.push(f.label());
        }
    }
    DiffSummary {
        previous: previous_path.to_string(),
        new_findings,
        resolved,
        persisting,
    }
}

/// Parse a previous ReadPEAS JSON result (also accepts `{ "findings": [...] }`).
pub fn load_previous_result(path: &str) -> Result<ExtractResult, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid previous JSON: {e}"))?;
    if !value.get("findings").is_some_and(|f| f.is_array()) {
        return Err("previous JSON has no 'findings' array".to_string());
    }
    serde_json::from_value::<ExtractResult>(value).map_err(|e| format!("invalid previous result: {e}"))
}

/// Print helper for the human diff line.
pub fn diff_line(diff: &DiffSummary) -> String {
    format!(
        "Diff vs previous: +{} new, -{} resolved, {} persisting",
        diff.new_findings.len(),
        diff.resolved.len(),
        diff.persisting
    )
}

#[allow(dead_code)]
fn _unused(_: &Finding) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(pw: &str) -> Finding {
        let mut f = Finding::new("credential", "HIGH", vec![format!("su user  # password: {pw}")]);
        f.password = Some(pw.to_string());
        f.note = Some(format!("found password {pw} in config"));
        f
    }

    #[test]
    fn redacts_secrets_everywhere() {
        let mut result = ExtractResult {
            findings: vec![cred("S3cret!Pass")],
            total: 1,
            ..Default::default()
        };
        let n = redact_result(&mut result);
        assert_eq!(n, 1);
        let f = &result.findings[0];
        assert_eq!(f.password.as_deref(), Some("[REDACTED]"));
        assert!(!f.commands[0].contains("S3cret!Pass"));
        assert!(f.note.as_deref().unwrap().contains("[REDACTED]"));
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("S3cret!Pass"));
    }

    #[test]
    fn diff_detects_new_and_resolved() {
        let mut a = Finding::new("sudo", "CRITICAL", vec![]);
        a.binary = Some("vim".into());
        a.full_path = Some("/usr/bin/vim".into());
        let mut b = Finding::new("suid", "CRITICAL", vec![]);
        b.binary = Some("find".into());
        b.full_path = Some("/usr/bin/find".into());
        let prev = ExtractResult {
            findings: vec![a.clone()],
            total: 1,
            ..Default::default()
        };
        let mut a2 = a.clone();
        a2.severity = "HIGH".into(); // same identity → persisting
        let cur = ExtractResult {
            findings: vec![a2, b],
            total: 2,
            ..Default::default()
        };
        let diff = compute_diff(&prev, &cur, "prev.json");
        assert_eq!(diff.new_findings.len(), 1);
        assert!(diff.new_findings[0].contains("find"));
        assert_eq!(diff.resolved.len(), 0);
        assert_eq!(diff.persisting, 1);
        assert!(diff_line(&diff).contains("+1 new"));
    }
}

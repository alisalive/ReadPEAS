//! SARIF 2.1.0 export (v2) for CI / code-scanning ingestion.

use serde_json::{json, Value};

use crate::model::ExtractResult;

/// SARIF result level for a ReadPEAS severity.
pub fn level_for(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

/// Stable rule id for a finding type.
pub fn rule_id(ftype: &str) -> String {
    format!("READPEAS-{}", ftype.to_uppercase())
}

/// Build the SARIF log for an extraction result.
pub fn to_sarif(result: &ExtractResult) -> Value {
    let mut ftypes: Vec<String> = Vec::new();
    for f in &result.findings {
        if !ftypes.contains(&f.ftype) {
            ftypes.push(f.ftype.clone());
        }
    }
    let rules: Vec<Value> = ftypes
        .iter()
        .map(|ft| {
            json!({
                "id": rule_id(ft),
                "name": rule_id(ft),
                "shortDescription": {"text": format!("ReadPEAS finding type: {ft}")},
                "fullDescription": {"text": format!("Privilege-escalation vector of type '{ft}' extracted from LinPEAS output.")},
                "defaultConfiguration": {"level": "warning"},
                "properties": {"tags": ["security", "privilege-escalation"]}
            })
        })
        .collect();

    let results: Vec<Value> = result
        .findings
        .iter()
        .map(|f| {
            let id = rule_id(&f.ftype);
            let rule_index = ftypes.iter().position(|x| *x == f.ftype).unwrap_or(0);
            let mut props = serde_json::Map::new();
            props.insert("type".into(), json!(f.ftype));
            props.insert("severity".into(), json!(f.severity));
            if let Some(c) = &f.certainty {
                props.insert("certainty".into(), json!(c));
            }
            if let Some(m) = &f.mitre_attack {
                props.insert("mitre_attack".into(), json!(m));
            }
            if let Some(c) = &f.cis_control {
                props.insert("cis_control".into(), json!(c));
            }
            if let Some(v) = &f.verify {
                props.insert("verify".into(), json!(v));
            }
            if let Some(cve) = &f.cve {
                props.insert("cve".into(), json!(cve));
            }
            if let Some(p) = &f.primary_command {
                if !p.is_empty() {
                    props.insert("primary_command".into(), json!(p));
                }
            }
            if let Some(n) = &f.note {
                props.insert("note".into(), json!(n));
            }
            let next: Vec<String> = match &f.primary_command {
                Some(p) if !p.is_empty() => p.clone(),
                _ => f
                    .commands
                    .iter()
                    .filter(|c| !c.trim_start().starts_with('#'))
                    .take(1)
                    .cloned()
                    .collect(),
            };
            let message = if next.is_empty() {
                f.label()
            } else {
                format!("{} — next step: {}", f.label(), next.join(" ; "))
            };
            json!({
                "ruleId": id,
                "ruleIndex": rule_index,
                "level": level_for(&f.severity),
                "message": {"text": message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "linpeas-output"}}}],
                "fingerprints": {"readpeas/v1": crate::util::sha256_hex(format!("{}|{}", f.identity(), f.severity).as_bytes())},
                "properties": Value::Object(props),
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ReadPEAS",
                    "version": crate::VERSION,
                    "semanticVersion": crate::VERSION,
                    "informationUri": "https://github.com/alisalive/ReadPEAS",
                    "rules": rules,
                }
            },
            "invocations": [{"executionSuccessful": result.error.is_none()}],
            "results": results,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    #[test]
    fn sarif_shape_and_levels() {
        let mut f = Finding::new("sudo", "CRITICAL", vec!["sudo /usr/bin/vim".into()]);
        f.certainty = Some("certain".into());
        f.mitre_attack = Some("T1548.003".into());
        let mut info = Finding::new("suid", "INFO", vec![]);
        info.certainty = Some("needs-check".into());
        let result = ExtractResult {
            os: "linux".into(),
            total: 2,
            findings: vec![f, info],
            ..Default::default()
        };
        let s = to_sarif(&result);
        assert_eq!(s["version"], "2.1.0");
        assert_eq!(s["runs"][0]["tool"]["driver"]["name"], "ReadPEAS");
        let results = s["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results[0]["ruleId"], "READPEAS-SUDO");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["properties"]["certainty"], "certain");
        assert_eq!(results[1]["level"], "note");
        assert!(results[0]["message"]["text"].as_str().unwrap().contains("sudo /usr/bin/vim"));
    }
}

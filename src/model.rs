//! Shared data model: findings, parsed result and the embedded GTFOBins database.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// A single privilege-escalation finding.
///
/// Field names intentionally mirror the JSON keys produced by the original
/// Python tool so that `-o json` output stays backwards compatible.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Finding {
    #[serde(rename = "type", default)]
    pub ftype: String,
    #[serde(default)]
    pub severity: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nopasswd: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_standard: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motd_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    /// `Some(Value::Null)` = encryption unknown, `Some(Value::Bool(_))` = known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,

    #[serde(default)]
    pub commands: Vec<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_commands: Option<Vec<String>>,

    // ── v2 fields (appended so v1 JSON stays a prefix-compatible subset) ──────
    /// "certain" (directly runnable now), "conditional" (needs a trigger or
    /// second step) or "needs-check" (version/heuristic-based).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certainty: Option<String>,
    /// What the vector gives the attacker (capabilities effect model, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    /// Safe command to confirm the vector before exploiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    /// MITRE ATT&CK technique (e.g. "T1548.003 - Sudo and Sudo Caching").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_attack: Option<String>,
    /// Related CIS control (generic CIS Controls v8 mapping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cis_control: Option<String>,
}

impl Finding {
    pub fn new(ftype: &str, severity: &str, commands: Vec<String>) -> Self {
        Self {
            ftype: ftype.to_string(),
            severity: severity.to_string(),
            commands,
            ..Default::default()
        }
    }

    /// Stable identity used for --diff comparison and dedupe.
    pub fn identity(&self) -> String {
        let detail = self
            .full_path
            .clone()
            .or_else(|| self.file.clone())
            .or_else(|| self.script_path.clone())
            .or_else(|| self.script.clone())
            .or_else(|| self.key_path.clone())
            .or_else(|| self.log_path.clone())
            .or_else(|| self.motd_path.clone())
            .or_else(|| self.socket_path.clone())
            .or_else(|| self.service_path.clone())
            .or_else(|| self.cron_path.clone())
            .or_else(|| self.binary_path.clone())
            .or_else(|| self.export_path.clone())
            .or_else(|| self.name.clone())
            .unwrap_or_default();
        format!(
            "{}|{}|{}|{}",
            self.ftype,
            self.binary.clone().unwrap_or_default(),
            detail,
            self.cve.clone().unwrap_or_default()
        )
    }

    /// Short human-readable label for diff reports.
    pub fn label(&self) -> String {
        let detail = self
            .full_path
            .clone()
            .or_else(|| self.file.clone())
            .or_else(|| self.script_path.clone())
            .or_else(|| self.script.clone())
            .or_else(|| self.key_path.clone())
            .or_else(|| self.log_path.clone())
            .or_else(|| self.motd_path.clone())
            .or_else(|| self.socket_path.clone())
            .or_else(|| self.service_path.clone())
            .or_else(|| self.cron_path.clone())
            .or_else(|| self.binary_path.clone())
            .or_else(|| self.export_path.clone())
            .or_else(|| self.name.clone())
            .unwrap_or_default();
        let extra = self.cve.clone().unwrap_or_default();
        if extra.is_empty() {
            format!("{} {} ({})", self.severity, self.ftype, detail)
        } else {
            format!("{} {} ({}) [{}]", self.severity, self.ftype, detail, extra)
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        match key {
            "type" => Some(&self.ftype),
            "severity" => Some(&self.severity),
            "binary" => self.binary.as_deref(),
            "full_path" => self.full_path.as_deref(),
            "caps" => self.caps.as_deref(),
            "script" => self.script.as_deref(),
            "file" => self.file.as_deref(),
            "script_path" => self.script_path.as_deref(),
            _ => None,
        }
    }
}

/// Coverage diagnostics: which LinPEAS sections / modules matched.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default)]
    pub sections_parsed: usize,
    #[serde(default)]
    pub modules_total: usize,
    #[serde(default)]
    pub modules_matched: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules_without_section: Vec<String>,
    /// True when the input has no recognisable LinPEAS section headers at all
    /// (wrong file, truncated or heavily reformatted output).
    #[serde(default)]
    pub truncated_suspicion: bool,
}

/// Provenance of the embedded GTFOBins snapshot.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GtfoMeta {
    pub source: String,
    pub snapshot_date: String,
    pub entries: usize,
    #[serde(default)]
    pub notes: String,
}

/// Difference against a previous ReadPEAS JSON result (`--diff`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    #[serde(default)]
    pub previous: String,
    #[serde(default)]
    pub new_findings: Vec<String>,
    #[serde(default)]
    pub resolved: Vec<String>,
    #[serde(default)]
    pub persisting: usize,
}

/// Result of extracting findings from a LinPEAS dump.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtractResult {
    pub os: String,
    pub total: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub tool_version: String,
    #[serde(default)]
    pub coverage: Coverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gtfobins: Option<GtfoMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffSummary>,
}

// ── GTFOBins database (embedded at compile time) ───────────────────────────────

#[derive(Clone, Debug, Default, Deserialize)]
pub struct GtfoEntry {
    #[serde(default)]
    pub sudo: Vec<String>,
    #[serde(default)]
    pub suid: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

static DB: OnceLock<HashMap<String, GtfoEntry>> = OnceLock::new();

const GTFOBINS_META_JSON: &str = include_str!("../data/gtfobins_meta.json");

pub fn gtfobins_meta() -> GtfoMeta {
    let mut meta: GtfoMeta = serde_json::from_str(GTFOBINS_META_JSON).unwrap_or_default();
    meta.entries = gtfobins().len();
    meta
}

pub fn gtfobins() -> &'static HashMap<String, GtfoEntry> {
    DB.get_or_init(|| {
        // The embedded file is a build-time asset; a parse failure here is a
        // programming error, not untrusted input.
        serde_json::from_str(include_str!("../data/gtfobins.json"))
            .expect("embedded gtfobins.json is valid JSON")
    })
}

pub fn lookup_sudo(binary: &str) -> Vec<String> {
    gtfobins()
        .get(binary)
        .map(|e| e.sudo.clone())
        .unwrap_or_default()
}

pub fn lookup_suid(binary: &str) -> Vec<String> {
    gtfobins()
        .get(binary)
        .map(|e| e.suid.clone())
        .unwrap_or_default()
}

pub fn lookup_capabilities(binary: &str) -> Vec<String> {
    gtfobins()
        .get(binary)
        .map(|e| e.capabilities.clone())
        .unwrap_or_default()
}

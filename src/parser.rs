//! Parse raw LinPEAS/WinPEAS output into labeled sections.

use regex::Regex;
use std::sync::OnceLock;

use crate::model::ExtractResult;

// ── ANSI escape codes ────────────────────────────────────────────────────────
// Covers color/style codes (ESC[...m), cursor moves, and other sequences.
fn ansi_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]|\x1b[@-_][0-?]*[ -/]*[@-~]").unwrap())
}

pub fn strip_ansi(text: &str) -> String {
    ansi_re().replace_all(text, "").into_owned()
}

// ── OS detection ─────────────────────────────────────────────────────────────

fn windows_keywords() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)winpeas|windows privilege escalation|windows local privilege").unwrap()
    })
}

/// Return "linux" or "windows" based on LinPEAS/WinPEAS header keywords.
pub fn detect_os(text: &str) -> &'static str {
    // Only scan the first 4 KB — the banner is always near the top.
    // Python slicing counts characters, so take 4096 chars (not bytes).
    let header: String = text.chars().take(4096).collect();
    if windows_keywords().is_match(&header) {
        "windows"
    } else {
        "linux"
    }
}

// ── Section splitting ─────────────────────────────────────────────────────────
//
// LinPEAS uses two header formats (after ANSI stripping):
//
//   Narrow sub-section (most common in practice):
//     ╔══════════╣ Section Name
//
//   Wide chapter header (wraps sub-sections in full LinPEAS runs):
//     ╔═══════════════════╣ Chapter Name ╠═══════════════════╗
//
// Both are treated as section boundaries.

fn section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Equivalent of Python: ^[╔]?[═]+╣[ \t]*(.+?)[ \t]*(?=[ \t]*╠|$)
    // (lookahead rewritten without lookaround; applied to a single line).
    RE.get_or_init(|| Regex::new(r"^[╔]?[═]+╣[ \t]*(.+?)[ \t]*(?:[ \t]*╠.*)?$").unwrap())
}

fn sub_section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^╚[═]+╣[ \t]*.+$").unwrap())
}

/// `{section_name: content}` preserving insertion order (first-seen order),
/// mirroring Python's ordered dict.
#[derive(Clone, Debug, Default)]
pub struct Sections {
    items: Vec<(String, String)>,
}

impl Sections {
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.items.iter().map(|(n, c)| (n, c))
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| c.as_str())
    }

    fn append(&mut self, name: &str, content: String) {
        if let Some((_, existing)) = self.items.iter_mut().find(|(n, _)| n == name) {
            existing.push('\n');
            existing.push_str(&content);
        } else {
            self.items.push((name.to_string(), content));
        }
    }
}

fn line_without_eol(line: &str) -> &str {
    let l = line.strip_suffix('\n').unwrap_or(line);
    l.strip_suffix('\r').unwrap_or(l)
}

fn flush_section(sections: &mut Sections, name: &str, lines: &[String]) {
    let joined: String = lines.concat();
    // Drop sub-section header lines (╚══════╣ ...) that are NOT section boundaries.
    let kept: String = joined
        .split_inclusive('\n')
        .filter(|l| !sub_section_re().is_match(line_without_eol(l)))
        .collect();
    let content = kept.trim().to_string();
    sections.append(name, content);
}

pub fn split_sections(text: &str) -> Sections {
    let mut sections = Sections::default();
    let mut current_name: Option<String> = None;
    let mut current_lines: Vec<String> = Vec::new();

    for raw_line in text.split_inclusive('\n') {
        let clean_line = strip_ansi(raw_line);
        let line_for_match = line_without_eol(&clean_line);
        if let Some(caps) = section_re().captures(line_for_match) {
            if let Some(cur) = current_name.take() {
                flush_section(&mut sections, &cur, &current_lines);
            }
            current_name = Some(caps[1].trim().to_string());
            current_lines.clear();
        } else if current_name.is_some() {
            current_lines.push(clean_line);
        }
    }
    if let Some(cur) = current_name {
        flush_section(&mut sections, &cur, &current_lines);
    }
    sections
}

// ── Main entry point ──────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub os: String,
    pub sections: Sections,
}

pub fn parse(text: &str) -> Parsed {
    let clean = strip_ansi(text);
    Parsed {
        os: detect_os(&clean).to_string(),
        sections: split_sections(text), // strips ANSI per-line internally
    }
}

/// Convenience: the "only Linux supported" error payload used by the extractor.
pub fn unsupported_os_result(os_name: &str) -> ExtractResult {
    ExtractResult {
        os: os_name.to_string(),
        total: 0,
        findings: Vec::new(),
        error: Some("Only Linux supported currently".to_string()),
        ..Default::default()
    }
}

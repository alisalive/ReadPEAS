//! Golden snapshot test (v2): the full JSON result for every sample must match
//! the snapshot in tests/golden/*.json.
//!
//! The v1 snapshots were captured from the Python original; v2 regenerated them
//! after intentional upgrades (certainty/effect/verify/ATT&CK/CIS fields,
//! sudo-version CVEs, setgid/shadow/doas vectors, re-ranked ordering).

use readpeas::extractor::extract;
use readpeas::input::decode_input;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[test]
fn golden_json_matches_v2_snapshot() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let golden_dir = root.join("tests").join("golden");
    let samples_dir = root.join("tests").join("samples");

    let mut entries: Vec<PathBuf> = fs::read_dir(&golden_dir)
        .expect("tests/golden exists")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 42, "expected one golden file per sample");

    for path in entries {
        let fname = path.file_name().unwrap().to_string_lossy().to_string();
        let sample_name = fname
            .strip_suffix(".json")
            .expect("golden name ends with .json")
            .to_string();
        let raw = decode_input(
            fs::read(samples_dir.join(&sample_name))
                .unwrap_or_else(|e| panic!("read sample {sample_name}: {e}")),
        );
        let result = extract(&raw);
        let got = serde_json::to_value(&result).expect("serialize result");
        let expected: Value = serde_json::from_str(
            &fs::read_to_string(&path).unwrap_or_else(|e| panic!("read golden {fname}: {e}")),
        )
        .expect("golden is valid JSON");

        assert_eq!(got, expected, "golden mismatch for {sample_name}");
    }
}

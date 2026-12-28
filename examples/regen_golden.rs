//! Regenerate tests/golden/*.json from the current extractor (v2 snapshot).
//! Run: cargo run --example regen_golden

use readpeas::extractor::extract;
use readpeas::input::decode_input;
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let samples_dir = root.join("tests").join("samples");
    let golden_dir = root.join("tests").join("golden");
    let mut names: Vec<String> = std::fs::read_dir(&golden_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    for fname in names {
        let sample_name = fname.strip_suffix(".json").unwrap().to_string();
        let raw = decode_input(std::fs::read(samples_dir.join(&sample_name)).unwrap());
        let result = extract(&raw);
        let text = serde_json::to_string_pretty(&result).unwrap();
        std::fs::write(golden_dir.join(&fname), format!("{text}\n")).unwrap();
        println!("regenerated {fname}: {} findings", result.total);
    }
}

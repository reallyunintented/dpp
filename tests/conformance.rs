//! Conformance runner: executes every case in fixtures/conformance/
//! manifest.json against the binary and asserts the observable contract.
//!
//! Third-party implementers: this corpus is yours too. Each case directory
//! holds self-contained inputs; `manifest.json` states the expected
//! observable outcome. Stability promise: exit codes, `valid`, `kind`,
//! `counts`, and warning *codes* are stable across versions. Message
//! strings and anything not in the manifest are explicitly unstable —
//! do not assert on them.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

#[test]
fn conformance_corpus() {
    let root = PathBuf::from("fixtures/conformance");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let cases = manifest.as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let dir = root.join(id);
        assert!(dir.is_dir(), "missing case dir: {id}");
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                a.as_str()
                    .unwrap()
                    .replace("{CASE}", &dir.to_string_lossy())
            })
            .collect();
        let expect = &case["expect"];
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(expect["exit"].as_u64().unwrap() as i32),
            "case {id}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Machine-checkable verdicts for verify/policy commands. Early
        // structural failures short-circuit before report construction
        // (no JSON on stdout); for those, exit code carries the verdict.
        if expect.get("valid").is_some() && (args[0] == "verify" || args[0] == "policy") {
            let mut json_args = args.clone();
            json_args.extend(["--format".to_string(), "json".to_string()]);
            let out = Command::new(bin()).args(&json_args).output().unwrap();
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
                assert_eq!(expect["valid"], false, "case {id}: expected a JSON report");
                continue;
            };
            assert_eq!(v["valid"], expect["valid"], "case {id}");
            if let Some(kind) = expect.get("kind") {
                assert_eq!(&v["kind"], kind, "case {id}");
            }
            if let Some(counts) = expect.get("counts") {
                assert_eq!(&v["counts"], counts, "case {id}");
            }
            if let Some(warnings) = expect.get("warnings") {
                let mut got: Vec<String> = v["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| w["code"].as_str().unwrap().to_string())
                    .collect();
                got.sort();
                let mut want: Vec<String> = warnings
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| w.as_str().unwrap().to_string())
                    .collect();
                want.sort();
                assert_eq!(got, want, "case {id}");
            }
        }
    }
}

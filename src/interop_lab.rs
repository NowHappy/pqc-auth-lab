//! Runs the independent Spring HTTP consumer with public, ephemeral fixtures.
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, String> {
        for _ in 0..20 {
            let path = std::env::temp_dir().join(format!(
                "pqc-auth-spring-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.to_string()),
            }
        }
        Err("Cannot allocate Spring experiment directory".into())
    }
    fn file(&self, name: &str) -> Result<fs::File, String> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        options.open(self.0.join(name)).map_err(|e| e.to_string())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run() -> Result<Value, String> {
    let jar = std::env::var_os("PQC_SPRING_JAR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("spring-consumer/build/libs/spring-consumer.jar")
        });
    if !jar.is_file() {
        return Err(
            "Spring consumer가 준비되지 않았습니다. 프로젝트 폴더에서 ./run-demo.sh 를 실행하세요."
                .into(),
        );
    }
    let scratch = Scratch::new()?;
    let fixtures = crate::token_lab::interop_fixtures()?;
    let mut input = scratch.file("fixtures.json")?;
    input
        .write_all(
            serde_json::to_string(&fixtures)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    drop(input);
    let log = scratch.file("consumer.log")?;
    let java = std::env::var_os("JAVA_BIN").unwrap_or_else(|| "java".into());
    let started = Instant::now();
    let mut process = Command::new(java)
        .arg("-Xmx256m")
        .arg("-jar")
        .arg(jar)
        .arg(format!(
            "--lab.fixtures={}",
            scratch.0.join("fixtures.json").display()
        ))
        .arg(format!(
            "--lab.report={}",
            scratch.0.join("report.json").display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log))
        .spawn()
        .map_err(|e| format!("Cannot start Java 25+ consumer (set JAVA_BIN): {e}"))?;
    let exit = loop {
        match process.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < Duration::from_secs(45) => {
                thread::sleep(Duration::from_millis(20))
            }
            result => {
                let _ = process.kill();
                let _ = process.wait();
                return Err(match result {
                    Err(error) => format!("Spring consumer wait failed: {error}"),
                    _ => "Spring consumer exceeded its 45-second limit".into(),
                });
            }
        }
    };
    let path = scratch.0.join("report.json");
    if !path.is_file() {
        let log = fs::read_to_string(scratch.0.join("consumer.log")).unwrap_or_default();
        let tail: String = log
            .chars()
            .rev()
            .take(1400)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(format!(
            "Spring consumer did not produce a report (exit {exit}). {tail}"
        ));
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() > 1_048_576 {
        return Err("Spring report exceeded size limit".into());
    }
    let mut report: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid Spring report: {e}"))?;
    let (passed, total) = check_results(&report, &fixtures)?;
    if exit.success() != (passed == total) {
        return Err("Spring exit status disagrees with HTTP result checks".into());
    }
    report["summary"] = json!({"passed":passed,"total":total});
    report["generated_at"] = fixtures["generated_at"].clone();
    report["producer"] = fixtures["producer"].clone();
    report["duration_ms"] = json!(started.elapsed().as_secs_f64() * 1000.0);
    Ok(report)
}

fn check_results(report: &Value, fixtures: &Value) -> Result<(usize, usize), String> {
    let results = report["results"]
        .as_array()
        .ok_or("Spring report has no HTTP results")?;
    let total = results.len();
    if total != fixtures["cases"].as_array().unwrap().len() * 2 {
        return Err(format!(
            "Incomplete Spring report: received {total} HTTP results"
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut passed = 0;
    for row in results {
        let id = row["id"].as_str().ok_or("Missing Spring result ID")?;
        let profile = row["profile"].as_str().ok_or("Missing Spring profile")?;
        if !["legacy", "pqc"].contains(&profile) || !seen.insert((id, profile)) {
            return Err("Duplicate or unknown Spring result profile".into());
        }
        let case = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .ok_or("Unknown Spring case ID")?;
        let expected = &case[format!("expected_{profile}")];
        let reason = &case[format!("expected_reason_{profile}")];
        if &row["expected_status"] != expected || &row["expected_reason"] != reason {
            return Err(format!(
                "Spring changed expected outcome for {id}/{profile}"
            ));
        }
        let success = row["status"] == *expected
            && row["reason"] == *reason
            && (row["status"] != 200 || row["subject"] == "fictional-demo-user");
        if row["passed"] != success {
            return Err(format!("Inconsistent Spring verdict for {id}/{profile}"));
        }
        if success {
            passed += 1;
        }
    }
    Ok((passed, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_wrong_reason_false_success_and_duplicate_evidence() {
        let fixtures = json!({"cases":[{"id":"case","expected_legacy":401,"expected_pqc":401,
            "expected_reason_legacy":"issuer","expected_reason_pqc":"issuer"}]});
        let original = json!({"results":[
            {"id":"case","profile":"legacy","status":401,"expected_status":401,"reason":"issuer","expected_reason":"issuer","passed":true},
            {"id":"case","profile":"pqc","status":401,"expected_status":401,"reason":"issuer","expected_reason":"issuer","passed":true}]});
        assert_eq!(check_results(&original, &fixtures).unwrap(), (2, 2));
        let mut wrong_reason = original.clone();
        wrong_reason["results"][0]["reason"] = json!("signature");
        assert!(check_results(&wrong_reason, &fixtures).is_err());
        let mut duplicate = original.clone();
        duplicate["results"][1] = duplicate["results"][0].clone();
        assert!(check_results(&duplicate, &fixtures).is_err());
        let incomplete = json!({"results":[original["results"][0].clone()]});
        assert!(check_results(&incomplete, &fixtures).is_err());
    }
}

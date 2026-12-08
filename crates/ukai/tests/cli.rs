//! End-to-end CLI tests for the primary `ukai` binary.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn ukai_in(config: &Path, data: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ukai"))
        .args(args)
        .current_dir(cwd)
        .env("UKAI_CONFIG_DIR", config)
        .env("UKAI_DATA_DIR", data)
        .output()
        .expect("ukai binary runs")
}

fn setup_dirs() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config");
    let data = root.join("data");
    let work = root.join("work");
    for path in [&config, &data, &work] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (dir, config, data, work)
}

#[test]
fn version_json_and_text_match_jail_v1_contract() {
    let (_dir, config, data, work) = setup_dirs();
    let out = ukai_in(&config, &data, &work, &["version", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["component"], "ukai-jail");
    assert_eq!(value["frozen"], true);
    assert!(value["schemas"]["receipt"].is_string());
    assert!(value["build"]["inputs"].is_string());

    let text = ukai_in(&config, &data, &work, &["version"]);
    assert!(text.status.success());
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("schemas frozen"), "{stdout}");
}

#[test]
fn auth_aliases_set_list_and_rm_never_echo_secrets() {
    let (_dir, config, data, work) = setup_dirs();

    // Empty listing via `ukai auth ls --json`.
    let empty = ukai_in(&config, &data, &work, &["auth", "ls", "--json"]);
    assert!(
        empty.status.success(),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );
    let ids: Vec<String> = serde_json::from_slice(&empty.stdout).unwrap();
    assert!(ids.is_empty(), "{ids:?}");

    // Store a credential via `ukai auth set`.
    let mut child = Command::new(env!("CARGO_BIN_EXE_ukai"))
        .args(["auth", "set", "demo-token"])
        .current_dir(&work)
        .env("UKAI_CONFIG_DIR", &config)
        .env("UKAI_DATA_DIR", &data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"super-secret-value\n")
        .unwrap();
    let set_out = child.wait_with_output().unwrap();
    assert!(
        set_out.status.success(),
        "{}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&set_out.stdout),
        String::from_utf8_lossy(&set_out.stderr)
    );
    assert!(!combined.contains("super-secret-value"));

    // List via `ukai auth ls` (text and json) — ID shown, value never shown.
    let listed_text = ukai_in(&config, &data, &work, &["auth", "ls"]);
    assert!(listed_text.status.success());
    let stdout = String::from_utf8_lossy(&listed_text.stdout);
    assert_eq!(stdout.trim(), "demo-token");
    assert!(!stdout.contains("super-secret-value"));

    let listed_json = ukai_in(&config, &data, &work, &["auth", "ls", "--json"]);
    assert!(listed_json.status.success());
    let ids: Vec<String> = serde_json::from_slice(&listed_json.stdout).unwrap();
    assert_eq!(ids, vec!["demo-token".to_owned()]);

    // Remove via `ukai auth rm`.
    let rm_out = ukai_in(&config, &data, &work, &["auth", "rm", "demo-token"]);
    assert!(
        rm_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rm_out.stderr)
    );

    let after = ukai_in(&config, &data, &work, &["auth", "ls", "--json"]);
    assert!(after.status.success());
    let ids: Vec<String> = serde_json::from_slice(&after.stdout).unwrap();
    assert!(ids.is_empty(), "{ids:?}");
}

#[test]
fn explain_state_ls_init_and_allow_work_through_ukai() {
    let (_dir, config, data, work) = setup_dirs();
    std::fs::write(work.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

    let explain = ukai_in(
        &config,
        &data,
        &work,
        &["explain", "--profile", "agent", "--json"],
    );
    assert!(
        explain.status.success(),
        "{}",
        String::from_utf8_lossy(&explain.stderr)
    );
    let explain_json: serde_json::Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(explain_json["policy"]["name"], "agent");
    assert_eq!(explain_json["policy"]["snapshot"]["profile"], "agent");

    let state_ls = ukai_in(&config, &data, &work, &["state", "ls", "--json"]);
    assert!(
        state_ls.status.success(),
        "{}",
        String::from_utf8_lossy(&state_ls.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&state_ls.stdout).unwrap(),
        serde_json::json!([])
    );

    let init = ukai_in(
        &config,
        &data,
        &work,
        &["init", "--workspace", work.to_str().unwrap()],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(work.join("ukai.toml").is_file());

    let allow = ukai_in(
        &config,
        &data,
        &work,
        &[
            "allow",
            "host",
            "api.example.test",
            "--workspace",
            work.to_str().unwrap(),
        ],
    );
    assert!(
        allow.status.success(),
        "{}",
        String::from_utf8_lossy(&allow.stderr)
    );

    // `ukai log` resolves to `tail` (exits 2 when no attempts exist yet, NOT "no verb or launch profile").
    let log = ukai_in(&config, &data, &work, &["log"]);
    assert_eq!(log.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&log.stderr);
    assert!(stderr.contains("tail:"), "{stderr}");
    assert!(!stderr.contains("no verb or launch profile"), "{stderr}");
}

#[test]
#[cfg(target_os = "macos")]
fn vm_status_and_reset_work_through_ukai() {
    let (_dir, config, data, work) = setup_dirs();
    let status = ukai_in(&config, &data, &work, &["vm", "status", "--json"]);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(v["running"], false);

    let reset = ukai_in(&config, &data, &work, &["vm", "reset", "--json"]);
    assert!(
        reset.status.success(),
        "{}",
        String::from_utf8_lossy(&reset.stderr)
    );
    let r: serde_json::Value = serde_json::from_slice(&reset.stdout).unwrap();
    assert_eq!(r["vm"], "reset");
    assert_eq!(r["removed"], 0);
}

#[test]
fn profile_none_emits_deprecation_warning_in_text_mode_and_stays_clean_in_json() {
    let (_dir, config, data, work) = setup_dirs();

    let text = ukai_in(&config, &data, &work, &["explain", "--profile", "none"]);
    assert!(text.status.success());
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(stderr.contains("--profile none is deprecated"), "{stderr}");

    let json = ukai_in(
        &config,
        &data,
        &work,
        &["explain", "--profile", "none", "--json"],
    );
    assert!(json.status.success());
    assert!(
        String::from_utf8_lossy(&json.stderr).is_empty(),
        "json mode keeps stderr clean"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(parsed["policy"]["name"], "none");

    let help = ukai_in(&config, &data, &work, &["run", "--help"]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("deprecated"), "{help_text}");
}

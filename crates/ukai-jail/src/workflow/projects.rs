//! Command inference never evaluates project files on the host.
use super::{Context, Path, PathBuf, Result, Task, ask, cache_path, data, fs, state};
use crate::canonical::sha256_prefixed;
use serde_json::{Value, json};
use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
use std::process::Command;

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn approvals(ctx: &Context, ws: &Path) -> Result<PathBuf> {
    Ok(state::config_dir(&ctx.env_settings, ctx.home.as_deref())
        .map_err(error)?
        .join("workflows")
        .join(crate::repo_approval::repo_key(ws)))
}
pub(super) fn manage(ctx: &Context, cache: bool, clear: bool) -> Result<()> {
    let ws = ctx.cwd.canonicalize().map_err(error)?;
    let dir = if cache {
        cache_path(&data(ctx)?, &ws)
    } else {
        approvals(ctx, &ws)?
    };
    println!("{dir:?}");
    if !dir.try_exists().map_err(error)? {
        println!("Empty");
        return Ok(());
    }
    state::check_state_ancestors(&dir).map_err(error)?;
    if clear {
        fs::remove_dir_all(&dir).map_err(error)?;
        println!("Cleared");
    } else {
        for entry in fs::read_dir(dir).map_err(error)? {
            let entry = entry.map_err(error)?;
            if cache {
                println!("{:?}", entry.file_name());
            } else if entry.path().extension().is_some_and(|s| s == "json") {
                state::check_state_file(&entry.path()).map_err(error)?;
                let saved: Value = serde_json::from_slice(&fs::read(entry.path()).map_err(error)?)
                    .map_err(error)?;
                println!("{saved}");
            }
        }
    }
    Ok(())
}

const INPUTS: &[&str] = &[
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.toml",
    "Cargo.lock",
    "Package.swift",
    "Package.resolved",
    "go.mod",
    "go.sum",
    "pyproject.toml",
    "requirements.txt",
    "uv.lock",
    "pytest.ini",
];
fn input(ws: &Path, path: &str) -> Result<Option<Vec<u8>>> {
    use std::{io::Read as _, os::unix::fs::OpenOptionsExt as _};
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(ws.join(path))
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let mut bytes = Vec::new();
    if !file.metadata().map_err(error)?.is_file() {
        return Err(format!("invalid input {path:?}"));
    }
    file.take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(format!("{path:?} exceeds the 16 MiB inspection limit"));
    }
    Ok(Some(bytes))
}
fn words(s: &str) -> Vec<String> {
    s.split_ascii_whitespace().map(str::to_owned).collect()
}

fn infer(ws: &Path, kind: &str, flags: &mut Vec<String>, custom: bool) -> Result<Vec<String>> {
    let install = kind == "install";
    let mut registry = None;
    let mut cmd = Vec::new();
    if let Some(raw) = input(ws, "package.json")? {
        flags.extend(words("--toolchain node"));
        let manifest: Value = serde_json::from_slice(&raw).map_err(error)?;
        let manager = if ws.join("pnpm-lock.yaml").is_file() {
            "pnpm"
        } else if ws.join("yarn.lock").is_file() {
            "yarn"
        } else {
            "npm"
        };
        if install {
            registry = Some("npm");
            cmd = words(&format!(
                "{manager} {} --ignore-scripts",
                if manager == "npm" && ws.join("package-lock.json").is_file() {
                    "ci"
                } else {
                    "install"
                }
            ));
            if manager == "npm" {
                cmd.extend(words("--no-audit --no-fund"));
            }
        } else if !custom {
            let script = if kind == "dev" && manifest["scripts"]["dev"].is_null() {
                "start"
            } else {
                kind
            };
            if let Some(body) = manifest["scripts"][script].as_str() {
                crate::diag!("package script {script:?} = {body:?}");
                cmd = words(&format!("{manager} run {script}"));
                let first = body.split_whitespace().next().unwrap_or("");
                let mut bins = vec![
                    "node_modules/esbuild/bin/esbuild".to_owned(),
                    format!(
                        "node_modules/@esbuild/darwin-{}/bin/esbuild",
                        if cfg!(target_arch = "aarch64") {
                            "arm64"
                        } else {
                            "x64"
                        }
                    ),
                ];
                if !first.is_empty()
                    && first
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                {
                    bins.push(format!("node_modules/.bin/{first}"));
                }
                for bin in bins {
                    if let Ok(path) = ws.join(bin).canonicalize()
                        && path.starts_with(ws.join("node_modules"))
                        && path.is_file()
                    {
                        flags.extend([
                            "--ro".into(),
                            path.to_str().ok_or("tool path is not UTF-8")?.to_owned(),
                        ]);
                    }
                }
            } else if kind == "test" {
                cmd = words("node --test");
            } else {
                return Err(format!("package.json has no {kind:?} script"));
            }
        }
    } else if ws.join("Cargo.toml").is_file() {
        flags.extend(words("--toolchain rust"));
        if cfg!(target_os = "macos") {
            flags.extend(words("--toolchain xcode --build-exec"));
        }
        if install {
            registry = Some("crates");
            cmd = words("cargo fetch");
        } else {
            cmd = words(&format!("cargo {kind} --offline"));
        }
    } else if ws.join("Package.swift").is_file() {
        flags.extend(words("--toolchain xcode --build-exec"));
        if install {
            return Err("Swift dependency resolution needs explicit host grants. Use run --profile agent --allow-host with the hosts in Package.resolved.".into());
        }
        cmd = words(&format!(
            "swift {kind} --disable-sandbox --build-system native"
        ));
    } else if ws.join("go.mod").is_file() {
        flags.extend(words("--toolchain go"));
        if cfg!(target_os = "macos") {
            flags.extend(words("--build-exec"));
        }
        if install {
            registry = Some("go");
            cmd = words("go mod download");
        } else {
            cmd = words(&format!("go {kind} ./..."));
        }
    } else if ["pyproject.toml", "requirements.txt", "pytest.ini", "tests"]
        .iter()
        .any(|name| ws.join(name).exists())
    {
        flags.extend(words("--toolchain python"));
        if install {
            registry = Some("pypi");
            cmd = if ws.join("requirements.txt").is_file() {
                words("python3 -m pip install --target .packages -r requirements.txt")
            } else {
                words("uv sync --frozen")
            };
        } else if kind == "build" {
            cmd = words("python3 -m compileall -q .");
        } else if ws.join("uv.lock").is_file() {
            cmd = words("uv run --offline --frozen python -m pytest");
        } else if ws.join("pytest.ini").is_file() || ws.join("pyproject.toml").is_file() {
            cmd = words("python3 -m pytest");
        } else {
            cmd = words("python3 -m unittest discover -s tests");
        }
        // Keep pip's local target out of the user's Python installation.
        if !custom
            && kind == "test"
            && ws.join("requirements.txt").is_file()
            && cmd.first().is_some_and(|s| s == "python3")
        {
            let module = cmd[2].clone();
            cmd.splice(1..3,["-c".to_owned(),"import runpy,sys; sys.path.insert(0,'.packages'); runpy.run_module(sys.argv.pop(1),run_name='__main__',alter_sys=True)".to_owned(),module]);
        }
    } else if !custom {
        return Err("no supported manifest. Use ukai try -- PROGRAM [ARGS]".into());
    }
    if kind == "dev" && !ws.join("package.json").is_file() {
        return Err("browser previews currently require Node and package.json".into());
    }
    if let Some(registry) = registry {
        flags.extend(words(&format!("--profile agent --registry {registry}")));
    }
    Ok(cmd)
}

fn clone_repo(binary: &Path, url: &str, task: &Task) -> Result<Option<PathBuf>> {
    let (host, path) = url
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .ok_or("expected https://host/owner/repo")?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        || path.is_empty()
        || !path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-_.".contains(&c))
        || path.split('/').any(|p| p == "..")
    {
        return Err(
            "only plain HTTPS Git URLs without credentials, queries or ports are allowed".into(),
        );
    }
    if task.workspace.is_some() || task.save || task.from.is_some() {
        return Err("remote try always uses a fresh directory and one-time approval".into());
    }
    crate::diag!(
        "Clone {url:?} in a contained run with HTTPS access to {host:?}, then inspect the checkout."
    );
    if task.plan {
        return Ok(None);
    }
    if !task.yes && !ask("Allow this checkout?")? {
        return Err("checkout cancelled".into());
    }
    let parent = std::env::temp_dir()
        .canonicalize()
        .map_err(error)?
        .join(format!("ukai-try-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&parent)
        .map_err(error)?;
    let ws = parent.join("project");
    crate::diag!("Checkout retained at {ws:?}");
    let status = Command::new(binary)
        .current_dir(&parent)
        .args([
            "run",
            "--profile",
            "agent",
            "--toolchain",
            "xcode",
            "--allow-host",
            host,
            "--ro",
            "/private/etc/ssl/cert.pem",
            "--",
            "git",
            "--config-env=http.proxy=https_proxy",
            "-c",
            "http.proxyAuthMethod=basic",
            "-c",
            "http.sslCAInfo=/private/etc/ssl/cert.pem",
            "-c",
            "http.version=HTTP/1.1",
            "-c",
            "credential.helper=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "http.followRedirects=false",
            "clone",
            "--no-recurse-submodules",
            "--depth=1",
            "--",
            url,
            "project",
        ])
        .status()
        .map_err(error)?;
    if !status.success() {
        return Err(format!("contained clone failed ({status})"));
    }
    Ok(Some(ws))
}
pub(super) fn launch(
    ctx: &Context,
    task: Task,
    kind: &str,
    port: Option<u16>,
    url: Option<String>,
) -> Result<()> {
    if kind == "try" && task.in_place {
        return Err("try always uses a private checkout".into());
    }
    let binary = std::env::current_exe().map_err(error)?;
    let ws = if let Some(url) = url {
        let Some(ws) = clone_repo(&binary, &url, &task)? else {
            return Ok(());
        };
        ws
    } else {
        task.workspace
            .as_ref()
            .unwrap_or(&ctx.cwd)
            .canonicalize()
            .map_err(error)?
    };
    let mut flags = vec![
        "--terminal".to_owned(),
        "detach".to_owned(),
        "--workspace".to_owned(),
        ws.to_str().ok_or("workspace is not UTF-8")?.to_owned(),
        if task.in_place {
            "--in-place"
        } else {
            "--isolate"
        }
        .into(),
    ];
    if task.cache {
        flags.push("--cache".into());
    }
    if let Some(p) = port {
        flags.extend(["--listen".into(), p.to_string()]);
    }
    for p in &task.connect {
        flags.extend(["--connect".into(), p.to_string()]);
    }
    if let Some(id) = &task.from {
        flags.extend(["--from".into(), id.clone()]);
    }
    let custom = kind == "try" && !task.args.is_empty();
    let mut cmd = infer(
        &ws,
        if kind == "try" { "test" } else { kind },
        &mut flags,
        custom,
    )?;
    if custom {
        cmd.clear();
    }
    let mut extra = task.args;
    if let Some(port) = port
        && let Some(raw) = input(&ws, "package.json")?
    {
        let manifest: Value = serde_json::from_slice(&raw).map_err(error)?;
        let first = manifest["scripts"][cmd.get(2).ok_or("missing preview script")?]
            .as_str()
            .and_then(|s| s.split_ascii_whitespace().next());
        let framework = match first {
            Some("vite") => Some("--host 127.0.0.1 --strictPort"),
            Some("next") => Some("--hostname 127.0.0.1"),
            Some("astro") => Some("--host 127.0.0.1"),
            _ => None,
        };
        if let Some(options) = framework {
            extra.extend(words(&format!("{options} --port {port}")));
        }
    }
    if !extra.is_empty()
        && cmd.first().is_some_and(|s| s == "npm")
        && cmd.get(1).is_some_and(|s| s == "run")
    {
        cmd.push("--".into());
    }
    cmd.extend(extra);
    crate::diag!("ukai run {flags:?} -- {cmd:?}");
    let checked = Command::new(&binary)
        .current_dir(&ws)
        .arg("explain")
        .args(&flags)
        .arg("--json")
        .output()
        .map_err(error)?;
    if !checked.status.success() {
        return Err(String::from_utf8_lossy(&checked.stderr).into_owned());
    }
    let explained: Value = serde_json::from_slice(&checked.stdout).map_err(error)?;
    let policy = explained["policy"]["digest"]
        .as_str()
        .ok_or("policy digest unavailable")?;
    if task.plan {
        println!(
            "{}",
            json!({"workspace":ws,"run":flags,"argv":cmd,"policy":policy,"network":explained["policy"]["snapshot"]["network"]})
        );
        return Ok(());
    }
    let network = &explained["policy"]["snapshot"]["network"];
    if network["mode"] == "proxy" {
        crate::diag!("Proxy destinations {}", network["allow"]);
    }
    if task.in_place {
        crate::diag!("This command can change the original checkout.");
    }
    if task.cache {
        crate::diag!(
            "Package cache is writable and shared with other opted-in runs of this project."
        );
    }
    let mut hashes = std::collections::BTreeMap::new();
    for path in INPUTS {
        if let Some(bytes) = input(&ws, path)? {
            hashes.insert(*path, sha256_prefixed(&bytes));
        }
    }
    let argv_hash = sha256_prefixed(&serde_json::to_vec(&cmd).map_err(error)?);
    let content =
        json!({"policy":policy,"action":kind,"run":flags,"argv_sha256":argv_hash,"inputs":hashes})
            .to_string();
    let key = sha256_prefixed(content.as_bytes());
    let saved = approvals(ctx, &ws)?.join(format!("{}.json", &key[7..]));
    if task.save && task.from.is_some() {
        return Err("replays require one-time approval".into());
    }
    if task.save {
        state::create_private_dir(saved.parent().expect("workflow dir")).map_err(error)?;
    }
    if saved.exists() || task.save {
        state::check_state_ancestors(&saved).map_err(error)?;
    }
    state::check_state_file(&saved).map_err(error)?;
    let known = fs::read_to_string(&saved).is_ok_and(|s| s == content);
    let remember = if task.save {
        true
    } else if task.yes || known {
        false
    } else if task.from.is_some() {
        if !ask("Run pending edits once with the displayed grants?")? {
            return Err("cancelled".into());
        }
        false
    } else {
        use std::io::{BufRead as _, Write as _};
        let mut tty=fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|"confirmation requires a terminal. Inspect with --plan, then pass --yes for one run or --save.")?;
        write!(tty, "Allow [o]nce, [s]ave for this workflow, or [N]o? ").map_err(error)?;
        let mut reply = String::new();
        std::io::BufReader::new(tty)
            .read_line(&mut reply)
            .map_err(error)?;
        match reply.trim().to_ascii_lowercase().as_str() {
            "o" | "once" | "y" | "yes" => false,
            "s" | "save" => true,
            _ => return Err("cancelled".into()),
        }
    };
    if remember {
        state::create_private_dir(saved.parent().expect("workflow dir")).map_err(error)?;
        state::check_state_ancestors(&saved).map_err(error)?;
        crate::repo_approval::write_operator_atomic(&saved, &content).map_err(error)?;
    }
    if let Some(p) = port {
        crate::diag!("Preview http://127.0.0.1:{p}/");
    }
    Err(Command::new(binary)
        .current_dir(ws)
        .arg("run")
        .args(["--expect-policy", policy])
        .args(flags)
        .arg("--")
        .args(cmd)
        .exec()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plan_only_detects_manifests_and_never_resolves_external_bins() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        for (marker, program) in [
            ("Cargo.toml", "cargo"),
            ("go.mod", "go"),
            ("Package.swift", "swift"),
            ("pytest.ini", "python3"),
        ] {
            fs::write(ws.join(marker), "").unwrap();
            assert_eq!(infer(ws, "test", &mut vec![], false).unwrap()[0], program);
            fs::remove_file(ws.join(marker)).unwrap();
        }
        fs::write(
            ws.join("package.json"),
            r#"{"scripts":{"test":"runner; touch escaped"}}"#,
        )
        .unwrap();
        fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
        std::os::unix::fs::symlink("/bin/sh", ws.join("node_modules/.bin/runner")).unwrap();
        let mut flags = Vec::new();
        assert_eq!(
            infer(ws, "test", &mut flags, false).unwrap(),
            ["npm", "run", "test"]
        );
        assert_eq!(flags, ["--toolchain", "node"]);
        assert!(!ws.join("escaped").exists());
        fs::write(ws.join("package-lock.json"), "{}").unwrap();
        assert_eq!(infer(ws, "install", &mut vec![], false).unwrap()[1], "ci");
    }
}

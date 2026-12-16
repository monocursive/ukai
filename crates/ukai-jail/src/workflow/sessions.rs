//! Read durable records. Stop requests are handled by the supervisor holding the lease.
use super::{Command, Context, Path, Result, data, fs, printable, state};
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;

fn read(dir: &Path, file: &str) -> Option<Value> {
    let p = dir.join(file);
    state::check_state_file(&p).ok()?;
    serde_json::from_reader(fs::File::open(p).ok()?.take(16 * 1024 * 1024)).ok()
}
fn details(dir: &Path) -> Value {
    let manifest = crate::overlay::load_manifest(dir);
    let mut denies = std::collections::BTreeMap::<String, usize>::new();
    let mut destinations = std::collections::BTreeSet::new();
    let mut operations = std::collections::BTreeMap::<String, usize>::new();
    let mut truncated = false;
    let trace = dir.join("trace.ndjson");
    let mut seen = false;
    if state::check_state_file(&trace).is_ok()
        && let Ok(file) = fs::File::open(trace)
    {
        seen = true;
        const MAX: u64 = 32 * 1024 * 1024;
        truncated = file.metadata().is_ok_and(|m| m.len() > MAX);
        for line in BufReader::new(file.take(MAX))
            .lines()
            .map_while(std::result::Result::ok)
        {
            let Ok(event) = serde_json::from_str::<Value>(&line) else {
                truncated = true;
                continue;
            };
            if let Some(op) = event["operation"].as_str() {
                *operations.entry(op.to_owned()).or_default() += 1;
            }
            let fields = &event["fields"];
            if let Some(dest) = fields["destination"].as_str() {
                destinations.insert(dest.to_owned());
            }
            if event["decision"] == "deny" {
                let reason = fields["reason"].as_str().unwrap_or("denied");
                let dest = fields["destination"].as_str().unwrap_or("");
                let hint = match reason {
                    "credential_path_denied" | "origin_mismatch" => {
                        "check provider origin and path bindings"
                    }
                    "credential_revoked" | "credential_unavailable" => {
                        "check auth ls, expiry and use budget"
                    }
                    "host_not_allowed" => "check the host, then use ukai allow host if intended",
                    "origin_unverified" => "confirm the client sends a matching TLS server name",
                    _ if !dest.is_empty() => "inspect the proxy decision with ukai tail",
                    _ => "review policy with ukai explain",
                };
                *denies
                    .entry(format!("{dest} {reason} ({hint})"))
                    .or_default() += 1;
            }
        }
    }
    json!({
        "changes":manifest.as_ref().map(|m|&m.changes),
        "patch":manifest.as_ref().map(|m|&m.patch_sha256),
        "overlay":manifest.as_ref().map(|m|m.status.as_str()),
        "trace_available":seen,"trace_incomplete":truncated,
        "denials":denies,"destinations":destinations,"operations":operations,
    })
}
fn running(dir: &Path) -> bool {
    matches!(
        state::Lease::probe_existing(&dir.join("jail.lock")),
        Ok(state::LeaseProbe::Held)
    )
}
fn recovery(dir: &Path, id: &str, active: bool) -> Value {
    if active {
        return Value::Null;
    }
    let receipt = state::read_capped(&dir.join("jail.json"), crate::cleanup::RECEIPT_MAX)
        .ok()
        .flatten()
        .and_then(|b| crate::gc::view::parse_receipt(&b, id).ok());
    if receipt.as_ref().is_some_and(|r| r.proves_tree_end()) {
        return Value::Null;
    }
    let state = state::read_capped(&dir.join("jail-state.json"), state::STATE_FILE_MAX)
        .ok()
        .flatten()
        .and_then(|b| crate::gc::view::parse_state(&b, id).ok());
    let Some(st) = state else {
        return if cfg!(target_os = "macos") {
            json!({"status":"incomplete"})
        } else {
            Value::Null
        };
    };
    if st.os != "macos" {
        return Value::Null;
    }
    let status = if st.custody_abandoned {
        "abandoned"
    } else if st.custody_released && receipt.is_some_and(|r| !r.tree_end.integrity_lost) {
        if st.gc_finished.is_some() {
            "verified"
        } else {
            "cleanup_pending"
        }
    } else {
        "incomplete"
    };
    json!({"status":status,"tree_empty":matches!(status,"verified"|"cleanup_pending").then_some(true),"scratch_removed":st.gc_removed_scratch,"finished":st.gc_finished})
}

fn list(ctx: &Context, all: bool) -> Result<Vec<Value>> {
    let parent = data(ctx)?.join("attempts");
    if !parent.exists() {
        return Ok(vec![]);
    }
    state::check_state_ancestors(&parent.join("entry")).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    for entry in fs::read_dir(parent).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let dir = entry.path();
        let name = entry.file_name();
        let Some(id) = name.to_str() else {
            continue;
        };
        if state::AttemptId::parse(id).is_err() || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let active = running(&dir);
        if !active && !all {
            continue;
        }
        let j = read(&dir, "jail.json").unwrap_or_default();
        let Some(p) = read(&dir, "policy.json") else {
            continue;
        };
        let policy = &p["snapshot"];
        let gaps = j["coverage"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|s| s["gaps"].as_array())
            .map(Vec::len)
            .sum::<usize>();
        let order = dir
            .join("policy.json")
            .metadata()
            .and_then(|m| m.modified())
            .ok();
        rows.push((
            order,
            json!({
                "id":id,"workspace":policy["roots"]["workspace"],"profile":policy["profile"],
                "launch":policy["launch"]["name"],"started":j["created_at"],"active":active,
                "recovery":recovery(&dir,id,active),"phase":j["phase"],"outcome":j["outcome"],"cleanup":j["state_cleanup"],
                "integrity":j["lifetime"]["integrity"],"tree_empty":j["lifetime"]["tree_empty"],
                "gaps":gaps,"development":policy["development"],
                "vault_binding":j["lifetime"]["native"]["details"]["vault"]["process_binding"],
                "credentials":j["credentials"].as_array().map(Vec::len),
                "vault_uses":j["lifetime"]["native"]["details"]["vault"]["injections_reserved"],
                "network":policy["network"]["mode"],"policy":p["policy_digest"]
            }),
        ));
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

fn show(row: &Value) {
    let text = |k: &str| row[k].as_str().unwrap_or("unknown");
    let outcome = &row["outcome"];
    let result = if row["active"] == true {
        "live".to_owned()
    } else if row["recovery"].is_object() && outcome["kind"] == "pending" {
        "interrupted (exit unknown)".to_owned()
    } else if outcome["kind"] == "exited" {
        format!("exit {}", outcome["code"])
    } else {
        outcome["kind"].as_str().unwrap_or("unknown").to_owned()
    };
    println!(
        "{}  {}  {}  {}  {:?}",
        text("id"),
        text("started"),
        result,
        text("profile"),
        text("workspace")
    );
    match row["recovery"]["status"].as_str() {
        Some("verified") => println!(
            "  Guardian verified the process tree drained · scratch removed {}",
            row["recovery"]["scratch_removed"]
        ),
        Some("cleanup_pending") => {
            println!("  Guardian verified the process tree drained · run ukai gc to finish cleanup")
        }
        Some("abandoned") => println!("  Abandoned by operator · cleanup unverified"),
        Some(_) => println!("  Cleanup unverified · inspect with ukai gc --dry-run"),
        None => {}
    }
    let dev = &row["development"];
    if let Some(port) = dev["listen"].as_u64() {
        println!("  preview http://127.0.0.1:{port}/");
    }
    if dev["connect"].as_array().is_some_and(|p| !p.is_empty()) {
        println!("  loopback TCP services {}", dev["connect"]);
    }
    if dev["cache"] == true {
        println!("  shared project cache");
    }
    if let Some(from) = dev["from"].as_str() {
        println!("  based on {from}");
    }
    if let Some(uses) = row["vault_uses"].as_u64() {
        println!(
            "  credential placements reserved {uses} · binding {}",
            text("vault_binding")
        );
        if !dev["limits"].is_null() {
            println!("  vault limits {}", dev["limits"]);
        }
    }
    if let Some(d) = row.get("details") {
        println!(
            "  supervisor receipt · tree empty {} · integrity {} · cleanup {} · coverage gaps {} · credentials {}",
            row["tree_empty"],
            text("integrity"),
            text("cleanup"),
            row["gaps"],
            row["credentials"]
        );
        println!(
            "  network {} · observed destinations {} · denials {}",
            text("network"),
            d["destinations"],
            d["denials"]
        );
        if d["trace_available"] == true {
            println!("  observed events {}", d["operations"]);
        }
        if d["trace_available"] != true || d["trace_incomplete"] == true {
            println!("  Local trace unavailable or incomplete.");
        }
        if let Some(changes) = d["changes"].as_array() {
            println!("  {} · {} changes", d["overlay"], changes.len());
            for c in changes {
                println!(
                    "    {} {}{}",
                    c["kind"].as_str().unwrap_or("?"),
                    c["path"],
                    if c["blocked"] == true {
                        " [protected]"
                    } else if c["sensitive"] == true {
                        " [sensitive]"
                    } else {
                        ""
                    }
                );
            }
        }
        if !outcome["error"].is_null() {
            println!("  {}", printable(&outcome["error"].to_string()));
        }
    }
}
pub(super) fn inspect(ctx: &Context, cmd: Command) -> Result<()> {
    let parent = data(ctx)?.join("attempts");
    if let Command::Stop { id } = cmd {
        state::AttemptId::parse(&id).map_err(|e| e.to_string())?;
        let dir = parent.join(&id);
        let path = dir.join("stop-request");
        state::check_state_ancestors(&path).map_err(|e| e.to_string())?;
        if !running(&dir) {
            return Err("no live supervisor for this attempt".into());
        }
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        println!("Requested stop of {id}");
        return Ok(());
    }
    if let Command::Recover { json } = cmd {
        if ctx.platform.state_identity().os != crate::records::Os::Macos {
            return Err("recover requires native macOS".into());
        }
        let pending = crate::gc::orphans::recover(ctx, !json);
        let rows: Vec<_> = list(ctx, true)?
            .into_iter()
            .filter(|r| r["recovery"].is_object())
            .collect();
        let unresolved = pending.max(
            rows.iter()
                .filter(|row| {
                    matches!(
                        row["recovery"]["status"].as_str(),
                        Some("incomplete" | "cleanup_pending")
                    )
                })
                .count(),
        );
        if json {
            println!("{}", json!({"unresolved":unresolved,"attempts":rows}));
        } else {
            for row in &rows {
                show(row);
            }
        }
        return Ok(());
    }
    crate::gc::orphans::recover(ctx, false);
    if let Command::Sessions { all, json } = cmd {
        let rows = list(ctx, all)?;
        if json {
            println!("{}", Value::Array(rows));
        } else if rows.is_empty() {
            println!("No matching sessions");
        } else {
            for row in rows {
                show(&row);
            }
        }
        return Ok(());
    }
    let rows = list(ctx, true)?;
    let ws = ctx.cwd.canonicalize().map_err(|e| e.to_string())?;
    let find = |id: Option<String>, skip: Option<&Value>| -> Result<Value> {
        let mut row = rows
            .iter()
            .find(|r| {
                Some(&r["id"]) != skip
                    && id.as_ref().map_or_else(
                        || r["workspace"].as_str() == ws.to_str(),
                        |id| r["id"] == *id,
                    )
            })
            .ok_or("no matching attempt. See ukai sessions --all")?
            .clone();
        row["details"] = details(&parent.join(row["id"].as_str().ok_or("missing attempt id")?));
        Ok(row)
    };
    match cmd {
        Command::Review(args) => {
            let r = find(args.id, None)?;
            if args.json {
                println!("{r}");
            } else {
                show(&r);
            }
        }
        Command::Compare { left, right, json } => {
            let a = find(left, None)?;
            let b = find(right, Some(&a["id"]))?;
            let paths = |r: &Value| {
                r["details"]["changes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|c| c["path"].as_str().map(str::to_owned))
                    .collect::<std::collections::BTreeSet<_>>()
            };
            let (x, y) = (paths(&a), paths(&b));
            let common = x.intersection(&y).collect::<Vec<_>>();
            let same = (!a["details"]["patch"].is_null() && !b["details"]["patch"].is_null())
                .then(|| a["details"]["patch"] == b["details"]["patch"]);
            if json {
                println!(
                    "{}",
                    json!({"left":a,"right":b,"common_paths":common,"same_recorded_patch":same})
                );
            } else {
                show(&a);
                show(&b);
                println!("Both touched {common:?}");
                if let Some(same) = same {
                    println!("Same recorded patch: {same}");
                }
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

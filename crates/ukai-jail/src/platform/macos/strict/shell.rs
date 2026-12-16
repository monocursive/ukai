//! Opt-in offline shell for the stock client. One stateless Streamable HTTP
//! MCP endpoint. Only the operator owns its listener and starts tool jails.
//! The caller checks the pinned process's socket before parsing any HTTP.
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read as _, Write as _},
    net::TcpStream,
    time::{Duration, Instant},
};

pub(super) const PORT: &str = "UKAI_INTERNAL_SHELL_PORT";

pub(crate) fn port() -> Result<u16, String> {
    env::var(PORT)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|p| *p >= 1024)
        .ok_or_else(|| "missing offline shell broker".into())
}

/// Add a single attempt-local server to the normal CLI invocation. No
/// persistent client settings, API keys, or credentials in server arguments.
pub(crate) fn configure(
    client: Option<&str>,
    prefix: usize,
    argv: &mut Vec<Vec<u8>>,
    envp: &mut Vec<String>,
) -> Result<(), String> {
    // Program::exec_pins includes the interpreter AND script for env
    // shebangs. Client options belong after that entire prefix.
    if !(1..=2).contains(&prefix) || argv.len() < prefix {
        return Err("missing client executable".into());
    }
    let url = format!("http://127.0.0.1:{}/mcp", port()?);
    envp.retain(|line| !matches!(line.split_once('='), Some(("NO_PROXY" | "no_proxy", _))));
    for k in ["NO_PROXY", "no_proxy"] {
        envp.push(format!("{k}=127.0.0.1"));
    }
    let mut extra = Vec::<String>::new();
    match client {
        Some("claude") => {
            if argv.iter().any(|a| a == b"--bare") {
                return Err("Claude --bare skips MCP. Use --restricted with --agent-shell".into());
            }
            for option in ["--restricted", "--strict-mcp-config"] {
                if !argv[prefix..].iter().any(|a| a == option.as_bytes()) {
                    extra.push(option.into());
                }
            }
            extra.push(format!(
                "--mcp-config={}",
                json!({"mcpServers":{"ukai":{"type":"http","url":url}}})
            ));
            extra.push("--allowedTools=mcp__ukai__shell".into());
            extra.push("--disallowedTools=Bash,PowerShell".into());
        }
        Some("opencode") if argv.get(prefix).is_some_and(|s| s == b"serve") => {
            let mut cfg = envp
                .iter()
                .find_map(|s| s.strip_prefix("OPENCODE_CONFIG_CONTENT="))
                .map(serde_json::from_str::<Value>)
                .transpose()
                .map_err(|_| "invalid OpenCode config")?
                .unwrap_or_else(|| json!({}));
            let obj = cfg.as_object_mut().ok_or("expected an OpenCode object")?;
            let servers = obj
                .entry("mcp")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("invalid OpenCode MCP settings")?;
            if servers
                .insert(
                    "ukai".into(),
                    json!({"type":"remote","url":url,"oauth":false,"timeout":70000}),
                )
                .is_some()
            {
                return Err("OpenCode already defines the ukai server".into());
            }
            let permissions = obj.entry("permission").or_insert_with(|| json!({}));
            if permissions.is_string() {
                *permissions = json!({"*":permissions.clone()});
            }
            let permissions = permissions
                .as_object_mut()
                .ok_or("invalid OpenCode permission settings")?;
            permissions.insert("bash".into(), json!("deny"));
            permissions.insert("ukai_shell".into(), json!("allow"));
            envp.retain(|s| !s.starts_with("OPENCODE_CONFIG_CONTENT="));
            envp.push(format!("OPENCODE_CONFIG_CONTENT={cfg}"));
        }
        _ => {
            return Err("offline shell requires a supported stock agent (use opencode run)".into());
        }
    }
    argv.splice(prefix..prefix, extra.into_iter().map(String::into_bytes));
    Ok(())
}

fn rpc(v: Value, execute: impl FnOnce(String) -> io::Result<Value>) -> Option<Value> {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let error = |code: i32, message: &str| {
        Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
    };
    if v["jsonrpc"] != "2.0" || !v["method"].is_string() {
        return error(-32600, "Invalid request");
    }
    if !id.is_string() && !id.is_number() {
        return None;
    }
    let params = &v["params"];
    let result = match v["method"].as_str()? {
        "initialize" => {
            let version = params["protocolVersion"]
                .as_str()
                .filter(|s| matches!(*s, "2025-03-26" | "2025-06-18" | "2025-11-25"))
                .unwrap_or("2025-11-25");
            json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"ukai","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools":[{
            "name":"shell",
            "description":"Run a noninteractive shell command in the current project. Use for reading files, editing, git, builds and tests. Offline /bin/sh, no provider credentials. Each command starts at the project root and shares file changes. 60 seconds per command.",
            "inputSchema":{"type":"object","properties":{"command":{"type":"string","minLength":1,"maxLength":8192}},"required":["command"],"additionalProperties":false}
        }]}),
        "tools/call" => {
            let args = &params["arguments"];
            let Some(cmd) = args["command"]
                .as_str()
                .filter(|s| !s.trim().is_empty() && s.len() <= 8192 && !s.contains('\0'))
            else {
                return error(-32602, "Expected a shell command");
            };
            if params["name"] != "shell" || args.as_object().is_none_or(|obj| obj.len() != 1) {
                return error(-32602, "Unknown tool or arguments");
            }
            let (fail, text) = match execute(cmd.to_owned()) {
                Ok(result) => (result["exit"] != 0, result.to_string()),
                Err(_) => (
                    true,
                    "Offline shell failed or command budget exhausted".into(),
                ),
            };
            json!({"content":[{"type":"text","text":text}],"isError":fail})
        }
        _ => return error(-32601, "Method not found"),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

// One length-delimited request per connection. Never interpret a second
// request or accept forwarding, chunking or a browser origin.
fn parse_header(header: &str, port: u16) -> Option<usize> {
    let mut lines = header.split("\r\n");
    if lines.next()? != "POST /mcp HTTP/1.1" {
        return None;
    }
    let mut length = None;
    let mut host = false;
    let mut json = false;
    for line in lines {
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        match key.to_ascii_lowercase().as_str() {
            "host" if !host && value == format!("127.0.0.1:{port}") => host = true,
            "content-length" if length.is_none() && value.bytes().all(|b| b.is_ascii_digit()) => {
                length = Some(value.parse::<usize>().ok()?)
            }
            "content-type"
                if !json
                    && value
                        .split(';')
                        .next()?
                        .trim()
                        .eq_ignore_ascii_case("application/json") =>
            {
                json = true
            }
            "origin" | "transfer-encoding" | "host" | "content-length" | "content-type" => {
                return None;
            }
            _ => {}
        }
    }
    length.filter(|n| host && json && (1..=32768).contains(n))
}

pub(super) fn request(
    mut s: TcpStream,
    execute: impl FnOnce(String) -> io::Result<Value>,
) -> io::Result<()> {
    s.set_nonblocking(false)?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    let until = Instant::now() + Duration::from_secs(3);
    let mut buf = Vec::new();
    let mut chunk = [0; 4096];
    let mut header = None;
    loop {
        let Some(left) = until.checked_duration_since(Instant::now()) else {
            return Ok(());
        };
        s.set_read_timeout(Some(left))?;
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if header.is_none() {
            if buf.len() > 16384 {
                return Ok(());
            }
            let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let text = std::str::from_utf8(&buf[..i]).unwrap_or("");
            let Some(len) = parse_header(text, s.local_addr()?.port()) else {
                return s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            };
            header = Some((i + 4, len));
        }
        let (start, len) = header.unwrap();
        if buf.len() < start + len {
            continue;
        }
        if buf.len() != start + len {
            return Ok(());
        }
        let Some(reply) = rpc(serde_json::from_slice(&buf[start..])?, execute) else {
            return s.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        };
        let body = reply.to_string();
        return write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_json_only_with_one_length() {
        let header = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:4141\r\nContent-Length: 42\r\nContent-Type: application/json";
        assert_eq!(parse_header(header, 4141), Some(42));
        assert_eq!(parse_header(header, 4142), None);
        for extra in [
            "Content-Length: 42",
            "Transfer-Encoding: chunked",
            "Origin: null",
            "Host: attacker",
            " Content-Length: 23",
        ] {
            assert_eq!(parse_header(&format!("{header}\r\n{extra}"), 4141), None);
        }
        assert_eq!(parse_header(&header.replace("42", "32769"), 4141), None);
    }
    #[test]
    fn only_a_named_shell_with_one_bounded_command_can_execute() {
        let call = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell","arguments":{"command":"node --test"}}});
        let reply = rpc(call.clone(), |cmd| {
            assert_eq!(cmd, "node --test");
            Ok(json!({"exit":1}))
        })
        .unwrap();
        assert_eq!(reply["result"]["isError"], true);
        for (k, v) in [
            ("name", json!("something")),
            ("arguments", json!({"command":"true","env":{}})),
            ("arguments", json!({"command":"x".repeat(8193)})),
            ("arguments", json!({"command":"x\0"})),
        ] {
            let mut bad = call.clone();
            bad["params"][k] = v;
            assert_eq!(rpc(bad, |_| panic!()).unwrap()["error"]["code"], -32602);
        }
        let mut notification = call;
        notification.as_object_mut().unwrap().remove("id");
        assert!(rpc(notification, |_| panic!()).is_none());
    }
}

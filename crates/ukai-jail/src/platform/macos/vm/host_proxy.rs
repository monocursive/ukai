//! Host-side credential vault and egress proxy for the macOS warm microVM.
//!
//! When a guest session advertises [`HOST_VAULT_PROXY_CONTRACT`], the macOS
//! host runs the exact same Rust HTTP/CONNECT/SOCKS5/TLS proxy and credential
//! vault (`crate::proxy` + `crate::vault`) on the host side of the VM
//! boundary:
//!
//! * Raw secret bytes and the ephemeral TLS CA private key stay strictly in
//!   macOS host memory — they never cross vsock and never enter guest RAM,
//!   tmpfs, or disk.
//! * The guest runs with **no** `VZNATNetworkDeviceAttachment` (no NIC / no IP
//!   route to the outside world). Every allowed outbound connection from the
//!   sandboxed Linux workload traverses the Linux loopback bridge, the guest's
//!   vsock proxy forwarder (`AF_VSOCK` CID=2 port [`PROXY_VSOCK_PORT`]),
//!   `vz`'s `VZVirtioSocketListener`, and `ukai-vm`'s per-attempt ingress
//!   relay directly into this host proxy's private Unix socket.
//! * Only the ephemeral **public** CA certificate PEM and placeholder
//!   environment variables (`vault:<attempt>:<id>`) cross into the guest.
//! * Live credential revocation and OAuth2 token refresh execute directly on
//!   the macOS host supervisor.

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::network::Rules;
use crate::observer::{ClassSummary, CoverageClass};
use crate::proxy::coverage::{Account, TraceSink, coverage};
use crate::proxy::{
    self, Budgets, ProxyConfig, ProxyHandle, ProxySink, ProxySummary, Resolver, SystemResolver,
};
use crate::records::{
    AppliedNetwork, CoverageEntry, ErrorCode, ErrorStage, Event, JailError, Remediation,
    SourceStatus,
};
use crate::trace::{Priority, SharedTrace};
use crate::vault::{Secret, Vault};

use super::protocol;

/// Guest session capability declaring support for host-side vault & egress proxy
/// over vsock port [`PROXY_VSOCK_PORT`].
pub const HOST_VAULT_PROXY_CONTRACT: &str = protocol::HOST_VAULT_PROXY_CONTRACT;

/// Dedicated vsock port on which the macOS host (`vz`) accepts proxied streams
/// initiated by the guest controller for the active attempt.
pub const PROXY_VSOCK_PORT: u32 = protocol::PROXY_VSOCK_PORT;

/// Resolver concurrency budget on the macOS host proxy.
const RESOLVER_IN_FLIGHT: usize = 64;

/// Maximum time spent draining active host proxy connections when an attempt
/// settles or cancels.
const STOP_DRAIN_BUDGET: Duration = Duration::from_secs(2);

/// Socket file name inside `<attempt_dir>/proxy/`.
const HOST_PROXY_SOCKET_NAME: &str = "host-proxy.sock";

/// Running host-side proxy and optional credential vault for one VM attempt.
pub(crate) struct HostProxy {
    socket_path: PathBuf,
    allowed_hosts: Vec<String>,
    tls_only: Vec<String>,
    handle: Option<ProxyHandle>,
    sink: Arc<TraceSink>,
    vault: Option<Arc<Vault>>,
    ca_pem: Option<String>,
    env: Vec<(String, String)>,
    summary: Option<ProxySummary>,
    stopped_at: Option<u128>,
}

impl HostProxy {
    /// Starts the macOS host-side proxy and (when `secrets` is non-empty)
    /// credential vault for `attempt_id`.
    ///
    /// Binds a private (`0600`) Unix socket at `<attempt_dir>/proxy/host-proxy.sock`
    /// inside a `0700` directory. Only the public CA PEM and placeholder env
    /// bindings are exposed through [`HostProxy::wire_spec`]; raw secrets stay
    /// inside [`Vault`] on the macOS host.
    ///
    /// # Errors
    /// Returns a [`JailError`] if proxy rules fail to parse, the vault cannot
    /// initialize, or the socket/proxy threads fail to start.
    pub(crate) fn start(
        attempt_id: &str,
        attempt_dir: &Path,
        network: &crate::policy::NetworkSnapshot,
        secrets: Vec<Arc<Secret>>,
        trace: Option<SharedTrace>,
    ) -> Result<Self, JailError> {
        let rules = network.proxy_rules().map_err(|error| {
            JailError::new(
                ErrorCode::InvalidConfig,
                ErrorStage::Preparing,
                Remediation::Configuration,
                format!("vm host proxy rules failed to parse: {error}"),
            )
        })?;
        Self::start_with_resolver(
            attempt_id,
            attempt_dir,
            network.allow.clone(),
            network.tls_only.clone(),
            rules,
            secrets,
            trace,
            Arc::new(SystemResolver::new(RESOLVER_IN_FLIGHT)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with_resolver(
        attempt_id: &str,
        attempt_dir: &Path,
        allowed_hosts: Vec<String>,
        tls_only: Vec<String>,
        rules: Rules,
        secrets: Vec<Arc<Secret>>,
        trace: Option<SharedTrace>,
        resolver: Arc<dyn Resolver + Send + Sync>,
    ) -> Result<Self, JailError> {
        let proxy_dir = attempt_dir.join("proxy");
        std::fs::create_dir_all(&proxy_dir).map_err(|error| {
            JailError::new(
                ErrorCode::StateWriteFailed,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("vm host proxy dir could not be created: {error}"),
            )
        })?;
        std::fs::set_permissions(&proxy_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                JailError::new(
                    ErrorCode::StateWriteFailed,
                    ErrorStage::Preparing,
                    Remediation::InspectState,
                    format!("vm host proxy dir permissions failed: {error}"),
                )
            },
        )?;
        let socket_path = proxy_dir.join(HOST_PROXY_SOCKET_NAME);
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            JailError::new(
                ErrorCode::BackendUnavailable,
                ErrorStage::Preparing,
                Remediation::HostSetup,
                format!("vm host proxy socket bind failed: {error}"),
            )
        })?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| {
                let _ = std::fs::remove_file(&socket_path);
                JailError::new(
                    ErrorCode::StateWriteFailed,
                    ErrorStage::Preparing,
                    Remediation::InspectState,
                    format!("vm host proxy socket permissions failed: {error}"),
                )
            },
        )?;

        let (vault, ca_pem, env) = if secrets.is_empty() {
            (None, None, Vec::new())
        } else {
            let vault = Arc::new(Vault::new(attempt_id, secrets).map_err(|error| {
                let _ = std::fs::remove_file(&socket_path);
                JailError::new(
                    ErrorCode::CredentialUnavailable,
                    ErrorStage::Preparing,
                    Remediation::Configuration,
                    format!("vm host vault initialization failed: {error}"),
                )
            })?);
            // Connections cross a dedicated per-attempt vsock tunnel rather
            // than the Linux sealed bridge, so no `UKAIPID2` preamble precedes
            // the HTTP/SOCKS5 bytes.
            vault.origins.disable_preamble();
            let monitor_trace = trace.clone();
            let monitor_attempt = attempt_id.to_owned();
            vault
                .start_monitor(Arc::new(move |id, generation, transition| {
                    let Some(trace) = &monitor_trace else {
                        return true;
                    };
                    let mut event = Event::lifecycle_note(
                        &monitor_attempt,
                        0,
                        SystemTime::now(),
                        crate::platform::elapsed_since_start_ns(),
                        transition,
                    );
                    event
                        .fields
                        .insert("kind".into(), Value::from("credential"));
                    event.fields.insert("credential_id".into(), Value::from(id));
                    event
                        .fields
                        .insert("uses_recorded".into(), Value::from(true));
                    event
                        .fields
                        .insert("generation".into(), Value::from(generation));
                    trace.lock().is_ok_and(|mut writer| {
                        writer.write_event(&event, Priority::Normal).is_ok()
                    })
                }))
                .map_err(|error| {
                    let _ = std::fs::remove_file(&socket_path);
                    JailError::new(
                        ErrorCode::CredentialUnavailable,
                        ErrorStage::Preparing,
                        Remediation::Configuration,
                        format!("vm host vault monitor failed: {error}"),
                    )
                })?;
            let ca = vault.ca_pem();
            let env = vault.environment();
            (Some(vault), Some(ca), env)
        };

        let sink = Arc::new(TraceSink::new(attempt_id, trace));
        let config = ProxyConfig {
            listener,
            rules,
            budgets: Budgets::DEFAULT,
            resolver,
            auth: None,
        };
        let proxy_sink: Arc<dyn ProxySink> = sink.clone();
        let handle =
            proxy::start_with_vault(config, proxy_sink, vault.clone()).map_err(|error| {
                let _ = std::fs::remove_file(&socket_path);
                JailError::new(
                    ErrorCode::BackendUnavailable,
                    ErrorStage::Preparing,
                    Remediation::HostSetup,
                    format!("vm host proxy failed to start: {error}"),
                )
            })?;

        Ok(Self {
            socket_path,
            allowed_hosts,
            tls_only,
            handle: Some(handle),
            sink,
            vault,
            ca_pem,
            env,
            summary: None,
            stopped_at: None,
        })
    }

    /// Private host socket path that `ukai-vm` forwards vsock port
    /// [`PROXY_VSOCK_PORT`] streams to for the lifetime of this attempt.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Wire descriptor sent to `ukai-vm` in `ToVm::Prepare`.
    ///
    /// Contains ONLY the host socket path (consumed by `ukai-vm`, never sent to
    /// the guest), the vsock port, the public CA certificate PEM, and the
    /// placeholder env vars. Raw secret bytes never appear here.
    #[must_use]
    pub(crate) fn wire_spec(&self) -> protocol::HostProxySpec {
        protocol::HostProxySpec {
            vsock_port: PROXY_VSOCK_PORT,
            socket_path: Some(self.socket_path.display().to_string()),
            ca_pem: self.ca_pem.clone(),
            env: self.env.clone(),
        }
    }

    /// Checks whether the host proxy accept loop is still alive, latching the
    /// timestamp if it stopped unexpectedly.
    pub(crate) fn check_alive(&mut self) {
        if self.stopped_at.is_none() && self.handle.as_ref().is_some_and(|handle| !handle.serving())
        {
            self.stopped_at = Some(crate::platform::elapsed_since_start_ns());
        }
    }

    /// Stops and drains the host proxy, removes its Unix socket, and latches
    /// the final [`ProxySummary`]. Idempotent.
    pub(crate) fn stop(&mut self) -> Option<ProxySummary> {
        if let Some(handle) = self.handle.take() {
            let summary = handle.stop(STOP_DRAIN_BUDGET);
            self.summary = Some(summary);
        }
        let _ = std::fs::remove_file(&self.socket_path);
        self.summary
    }

    /// Computes host-verified `proxy.net` coverage for this attempt's receipt.
    #[must_use]
    pub(crate) fn proxy_coverage(&self) -> ClassSummary {
        let (delivered, lost, resolver_refused) = self.sink.account();
        coverage(&Account {
            delivered,
            lost,
            resolver_refused,
            missing: self.summary.map(|summary| summary.results_missing),
            stopped_at: self.stopped_at,
            now: crate::platform::elapsed_since_start_ns(),
        })
    }

    /// Converts host-verified `proxy.net` coverage into a receipt `CoverageEntry`.
    #[must_use]
    pub(crate) fn proxy_coverage_entry(&self) -> CoverageEntry {
        let summary = self.proxy_coverage();
        let sources = if summary.status == SourceStatus::Unsupported {
            Vec::new()
        } else {
            vec![CoverageClass::ProxyNet.source().to_owned()]
        };
        let observed_count = match summary.status {
            SourceStatus::Active => summary.observed_count,
            _ => None,
        };
        CoverageEntry {
            status: summary.status,
            sources,
            observed_count,
            gaps: summary.gaps,
            resolver_refused: (summary.resolver_refused > 0).then_some(summary.resolver_refused),
        }
    }

    /// The `applied.network` group describing host-side VM proxy enforcement.
    #[must_use]
    pub(crate) fn applied_network(&self) -> AppliedNetwork {
        AppliedNetwork {
            mode: "proxy".to_owned(),
            mechanism: Some("macos-host-proxy+vsock-tunnel+guest-loopback-bridge".to_owned()),
            allowed_hosts: self.allowed_hosts.clone(),
            tls_only: self.tls_only.clone(),
        }
    }

    /// Host-verified vault details, when credentials were vaulted on the host.
    #[must_use]
    pub(crate) fn vault_details(&self) -> Option<Value> {
        self.vault.as_ref().map(|vault| vault.details())
    }
}

impl Drop for HostProxy {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{HostRule, Rules};
    use crate::proxy::{FixtureAnswer, FixtureResolver};
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::os::unix::net::UnixStream;

    fn policy_for(origins: &[&str], header: Option<(&str, Option<&str>)>) -> crate::vault::Policy {
        crate::vault::Policy {
            hosts: origins.iter().map(|s| (*s).to_owned()).collect(),
            allow_plaintext: origins.iter().any(|s| s.starts_with("http://")),
            header: header.map(|(name, prefix)| crate::vault::Header {
                name: name.to_owned(),
                prefix: prefix.map(str::to_owned),
            }),
            ..crate::vault::Policy::default()
        }
    }

    #[test]
    fn wire_spec_never_contains_raw_secret_or_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let raw_secret = b"sk-ant-host-only-super-secret-value-9876543210";
        let secret = Arc::new(
            Secret::new(
                "provider".to_owned(),
                policy_for(&["https://api.example.com"], Some(("x-api-key", None))),
                raw_secret.to_vec(),
            )
            .unwrap(),
        );
        let rules = Rules::new(vec![HostRule::parse("api.example.com").unwrap()], &[]).unwrap();
        let mut host_proxy = HostProxy::start_with_resolver(
            "att_00000000-0000-4000-8000-000000000099",
            dir.path(),
            vec!["api.example.com:443".to_owned()],
            vec!["api.example.com:443".to_owned()],
            rules,
            vec![secret],
            None,
            Arc::new(FixtureResolver::default()),
        )
        .expect("starts host proxy");

        let spec = host_proxy.wire_spec();
        let serialized = serde_json::to_string(&spec).expect("serializes");
        assert!(
            !serialized.contains(std::str::from_utf8(raw_secret).unwrap()),
            "raw secret must never cross to guest: {serialized}"
        );
        assert!(
            !serialized.contains("PRIVATE KEY"),
            "CA private key must never cross to guest: {serialized}"
        );
        assert!(
            spec.ca_pem
                .as_deref()
                .is_some_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----")),
            "public CA cert is provided"
        );
        assert_eq!(
            spec.env,
            vec![(
                "UKAI_VAULT_PROVIDER".to_owned(),
                "vault:att_00000000-0000-4000-8000-000000000099:provider".to_owned(),
            )]
        );
        assert!(host_proxy.socket_path().exists());

        let summary = host_proxy.stop().expect("summary on stop");
        assert_eq!(summary.results_missing, 0);
        assert!(!host_proxy.socket_path().exists());
    }

    #[test]
    fn host_proxy_enforces_allowlist_and_substitutes_vault_secret_on_host() {
        let dir = tempfile::tempdir().unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").expect("upstream tcp");
        let port = upstream.local_addr().unwrap().port();
        let received = std::thread::spawn(move || {
            let (mut conn, _) = upstream.accept().expect("accepts upstream");
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).expect("reads upstream request");
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("writes upstream response");
            req
        });

        let raw_secret = b"real-host-secret-token-xyz";
        let origin = format!("http://api.test:{port}");
        let secret = Arc::new(
            Secret::new(
                "api".to_owned(),
                policy_for(&[&origin], Some(("x-api-key", None))),
                raw_secret.to_vec(),
            )
            .unwrap(),
        );
        // Explicitly grant the loopback upstream IP for this unit test while
        // keeping disallowed hosts refused.
        let rules = Rules::new(
            vec![
                HostRule::parse(&format!("api.test:{port}")).unwrap(),
                HostRule::parse(&format!("127.0.0.1:{port}")).unwrap(),
            ],
            &[],
        )
        .unwrap();
        let resolver = FixtureResolver::default();
        resolver.script(
            "api.test",
            vec![FixtureAnswer::Addresses(vec![IpAddr::V4(
                Ipv4Addr::LOCALHOST,
            )])],
        );
        resolver.script(
            "evil.test",
            vec![FixtureAnswer::Addresses(vec![IpAddr::V4(
                Ipv4Addr::LOCALHOST,
            )])],
        );

        let mut host_proxy = HostProxy::start_with_resolver(
            "att_00000000-0000-4000-8000-000000000100",
            dir.path(),
            vec![format!("api.test:{port}")],
            vec![],
            rules,
            vec![secret],
            None,
            Arc::new(resolver),
        )
        .expect("starts host proxy");

        // 1. Disallowed host is denied on the macOS host.
        {
            let mut client = UnixStream::connect(host_proxy.socket_path()).expect("connects");
            client
                .write_all(
                    format!(
                        "GET http://evil.test:{port}/steal HTTP/1.1\r\nHost: evil.test:{port}\r\n\
                         X-Api-Key: vault:att_00000000-0000-4000-8000-000000000100:api\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(
                reply.contains("403") && reply.contains("host_not_allowed"),
                "disallowed host must be refused: {reply}"
            );
        }

        // 2. Allowed host gets the real secret substituted strictly on the host.
        {
            let mut client = UnixStream::connect(host_proxy.socket_path()).expect("connects");
            client
                .write_all(
                    format!(
                        "GET http://api.test:{port}/v1/test HTTP/1.1\r\nHost: api.test:{port}\r\n\
                         X-Api-Key: vault:att_00000000-0000-4000-8000-000000000100:api\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(reply.contains("200 OK") && reply.ends_with("ok"), "{reply}");
        }

        let upstream_req = received.join().unwrap();
        assert!(
            upstream_req.contains("x-api-key: real-host-secret-token-xyz")
                || upstream_req.contains("X-Api-Key: real-host-secret-token-xyz"),
            "upstream must receive substituted real secret: {upstream_req}"
        );
        assert!(
            !upstream_req.contains("vault:att_"),
            "placeholder must be replaced: {upstream_req}"
        );

        let summary = host_proxy.stop().expect("summary");
        assert_eq!(summary.results_missing, 0);
        assert_eq!(summary.results_emitted, 2);
        let cov = host_proxy.proxy_coverage();
        assert_eq!(cov.status, crate::records::SourceStatus::Active);
        assert_eq!(cov.observed_count, Some(2));
    }
}

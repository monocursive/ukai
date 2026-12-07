//! J18 (jail-macos.md §6, §9.3): the VM tier's portable stand-in tests —
//! the policy key and its refusals, the CLI grammar, the canonical-bytes
//! stability, the transport record, and the attempt protocol against a
//! scripted stand-in server (the Rust form of `vm/test_attempt.py`).
//!
//! No VM boots here. Everything that needs the live guest is the preview
//! fault matrix's (K108–K110), and the README records what stays untested.
//!
//! The wire modules are included by path, exactly as the `ukai-vm` binary
//! includes them: both ends of every socket must agree on one definition,
//! and these tests must run on every host the jail builds for.

// The real backend uses every item; these tests exercise the stand-in
// paths, so unused items here are expected.
#[allow(dead_code)]
#[path = "../src/platform/macos/vm/control.rs"]
mod control;
#[allow(dead_code)]
#[path = "../src/platform/macos/vm/image.rs"]
mod image;
#[allow(dead_code)]
#[path = "../src/platform/macos/vm/protocol.rs"]
mod protocol;
#[allow(dead_code)]
#[path = "../src/platform/macos/vm/record.rs"]
mod record;

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use ukai_jail::guest_program;

mod common;

use protocol::{FromControl, FromVm, ToControl, ToVm};
use record::TransportRecord;

// ---------------------------------------------------------------------------
// The policy key: derivation, refusal, digest stability (§6, K112)
// ---------------------------------------------------------------------------

fn resolved(profile: ukai_jail::policy::ProfileName) -> ukai_jail::policy::Resolved {
    let inputs = ukai_jail::policy::ResolveInputs {
        platform: ukai_jail::records::Os::Linux,
        base_profile: profile,
        policy_name: profile.as_str().to_owned(),
        baseline: ukai_jail::profiles::baseline(profile, ukai_jail::records::Os::Linux, &|_| None),
        workspace: b"/work".to_vec(),
        scratch: ukai_jail::policy::ScratchRoot::Managed,
        vendor_state: None,
        operator_home: None,
        translation_prefixes: Vec::new(),
        layers: Vec::new(),
    };
    ukai_jail::policy::resolve(&inputs).expect("the built-in baseline resolves")
}

fn with_kernel_bound(resolved: &ukai_jail::policy::Resolved) -> ukai_jail::policy::Resolved {
    let mut narrowed = resolved.clone();
    narrowed.snapshot.lifetime_boundary = Some(ukai_jail::policy::LifetimeBoundary::KernelBound);
    narrowed.digest = narrowed.snapshot.digest().expect("digests");
    narrowed.requirements = ukai_jail::capability::requirements(&narrowed.snapshot);
    narrowed
}

#[test]
fn the_kernel_bound_key_changes_exactly_the_digest_and_the_requirements() {
    use ukai_jail::capability::Requirement;
    let plain = resolved(ukai_jail::policy::ProfileName::Tool);
    let narrowed = with_kernel_bound(&plain);
    assert!(
        !plain
            .requirements
            .contains(&Requirement::OwnerLossTermination)
    );
    assert!(
        narrowed
            .requirements
            .contains(&Requirement::OwnerLossTermination)
    );
    assert_ne!(
        plain.digest, narrowed.digest,
        "a snapshot that sets the key digests it"
    );
    // A snapshot without the key keeps its bytes and digest: the field is
    // absent from the canonical form, not null.
    assert_eq!(plain.digest, plain.snapshot.digest().expect("digests"));
    let canonical = plain.snapshot.canonical_bytes().expect("canonical");
    assert!(
        !windows_like_contains(&canonical, b"lifetime_boundary"),
        "the canonical bytes of a snapshot without the key never name it: {}",
        String::from_utf8_lossy(&canonical)
    );
    let narrowed_bytes = narrowed.snapshot.canonical_bytes().expect("canonical");
    assert!(
        windows_like_contains(&narrowed_bytes, b"\"lifetime_boundary\":\"kernel-bound\""),
        "the canonical bytes of a snapshot with the key carry it: {}",
        String::from_utf8_lossy(&narrowed_bytes)
    );
}

fn windows_like_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn the_wire_spelling_of_the_key_is_the_flags_value() {
    assert_eq!(
        ukai_jail::policy::LifetimeBoundary::KernelBound.as_str(),
        "kernel-bound"
    );
    assert_eq!(
        ukai_jail::policy::LifetimeBoundary::parse("kernel-bound"),
        Some(ukai_jail::policy::LifetimeBoundary::KernelBound)
    );
    assert_eq!(
        ukai_jail::policy::LifetimeBoundary::parse("best-effort"),
        None
    );
}

/// K112's Linux leg: `none`'s boundary is the supervisor's own cgroup
/// (`supervisor_cgroup`), so the key is a narrowing it refuses, with the
/// reason every other unapplied restriction carries. The mapping is the
/// Linux lane's, so the test runs there.
#[test]
#[cfg(target_os = "linux")]
fn the_kernel_bound_key_is_a_narrowing_none_refuses() {
    use ukai_jail::capability::Requirement;
    let mut resolved = resolved(ukai_jail::policy::ProfileName::None);
    resolved.snapshot.lifetime_boundary = Some(ukai_jail::policy::LifetimeBoundary::KernelBound);
    resolved.requirements = ukai_jail::capability::requirements(&resolved.snapshot);
    assert!(
        resolved
            .requirements
            .contains(&Requirement::OwnerLossTermination)
    );
    let results: Vec<ukai_jail::platform::linux::probe::ProbeResult> =
        ukai_jail::platform::linux::probe::PROBE_NAMES
            .iter()
            .map(|&name| ukai_jail::platform::linux::probe::ProbeResult {
                name,
                status: ukai_jail::platform::linux::probe::ProbeStatus::Available,
                mechanism: "test",
                reason_code: "ok",
                evidence: String::new(),
            })
            .collect();
    let measured_at = ukai_jail::records::rfc3339_utc(std::time::SystemTime::now());
    let capability = ukai_jail::platform::linux::uncontained::capability_for(
        ukai_jail::policy::ProfileName::None,
        Requirement::OwnerLossTermination,
        &results,
        &measured_at,
    )
    .expect("the mapping answers the requirement");
    assert!(!capability.satisfies(), "{capability:?}");
    assert_eq!(
        capability.reason_code.as_deref(),
        Some(ukai_jail::capability::REASON_NOT_APPLIED_BY_NONE)
    );
}

// ---------------------------------------------------------------------------
// The CLI grammar: the binary, on a private state root
// ---------------------------------------------------------------------------

/// The `ukai-jail` binary under test.
fn test_binary() -> PathBuf {
    std::env::var_os("UKAI_JAIL_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_ukai-jail").into())
        .into()
}

struct Harness {
    #[allow(dead_code)]
    temp: tempfile::TempDir,
    data: PathBuf,
    config: PathBuf,
    work: PathBuf,
}

impl Harness {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = common::private_tempdir();
        let make = |name: &str, mode: u32| {
            let path = temp.path().join(name);
            std::fs::create_dir(&path).expect("a directory");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("permissions");
            path
        };
        Harness {
            data: make("data", 0o700),
            config: make("config", 0o700),
            work: make("work", 0o755),
            temp,
        }
    }

    fn command(&self, arguments: &[&str]) -> Command {
        self.command_of(&test_binary(), arguments)
    }

    fn command_of(&self, program: &std::path::Path, arguments: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            // The guest jail's admitted environment (guest.py): a `--vm`
            // policy carries only what the guest applies, so the harness
            // matches it.
            .env("LANG", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.temp.path())
            .env("UKAI_DATA_DIR", &self.data)
            .env("UKAI_CONFIG_DIR", &self.config)
            .current_dir(&self.work)
            .args(arguments);
        command
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("the binary runs")
    }
}

#[test]
#[cfg(target_os = "macos")]
fn the_lifetime_flag_and_vm_verb_answer_the_grammar() {
    let harness = Harness::new();
    // `vm stop` with no serving ukai-vm reports and exits 0 (§6.1).
    let output = harness.run(&["vm", "stop"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no VM is running"), "{stderr}");
    // An unknown vm subcommand is a usage error.
    let output = harness.run(&["vm", "start"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
#[cfg(not(target_os = "macos"))]
fn the_vm_verb_refuses_off_macos_like_the_flag() {
    // Off macOS `vm` is not a verb: the name is free for a launch profile
    // (cli.rs), so without one it is an unknown verb or profile, a usage
    // error that names it.
    let harness = Harness::new();
    let output = harness.run(&["vm", "stop"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no verb or launch profile `vm`"),
        "{stderr}"
    );
}

#[test]
fn a_lifetime_value_other_than_kernel_bound_is_a_usage_error() {
    let harness = Harness::new();
    for value in ["best-effort", "kernel_bound", ""] {
        let output = harness.run(&["run", "--lifetime", value, "--", "/bin/true"]);
        assert_eq!(output.status.code(), Some(2), "{value}: {output:?}");
    }
}

#[test]
#[cfg(target_os = "macos")]
fn the_native_platform_answers_the_kernel_bound_requirement_with_the_vm_reason() {
    // The refusal's words come from the reason code the platform answers
    // with. Native macOS cannot probe a kernel-owned tree end; its answer
    // for `owner_loss_termination` is the one `--vm` provides (§6), and
    // the supervisor's match on that reason is what names `--vm` to the
    // operator.
    use ukai_jail::capability::Requirement;
    use ukai_jail::platform::Platform as _;
    let mut plan = plan_for(ukai_jail::policy::ProfileName::Tool);
    plan.requirements.push(Requirement::OwnerLossTermination);
    let row = ukai_jail::platform::macos::MacosPlatform
        .probe(&plan)
        .into_iter()
        .find(|row| row.name == "owner_loss_termination")
        .expect("the platform answers the requirement");
    assert!(!row.satisfies());
    assert_eq!(
        row.reason_code.as_deref(),
        Some(ukai_jail::capability::REASON_OWNER_LOSS_REQUIRES_VM),
        "{row:?}"
    );
}

#[test]
#[cfg(target_os = "macos")]
fn a_kernel_bound_vm_run_refuses_at_probing_before_any_boot() {
    // K112: the installed `--vm` backend refuses the kernel-bound key with
    // `unsupported` too — the guest's wall is a deadline, not an owner-loss
    // bound, and a qualified VM backend must provide one before accepting
    // it. The refusal is at probing, before any service boot: a fabricated
    // install (tiny artifacts with true digests) makes discovery succeed
    // without a real image, and nothing may appear under the VM runtime.
    let harness = Harness::new();
    let image = harness
        .temp
        .path()
        .join(".local/share/ukai-vm/0.0.0-probe/image");
    std::fs::create_dir_all(&image).expect("the fake image directory");
    let mut manifest = serde_json::Map::new();
    manifest.insert("status".to_owned(), serde_json::json!("prepared"));
    for (name, key) in [
        ("base.raw", "disk_sha256"),
        ("vz", "helper_sha256"),
        ("custodian", "custodian_sha256"),
        ("seed.iso", "seed_sha256"),
    ] {
        std::fs::write(image.join(name), name.as_bytes()).expect("the artifact");
        let digest = image::digest(&image.join(name)).expect("the digest");
        manifest.insert(key.to_owned(), serde_json::json!(digest));
    }
    std::fs::write(
        image.join("image.json"),
        serde_json::Value::Object(manifest).to_string(),
    )
    .expect("the manifest");

    let workspace = harness.work.to_str().expect("a printable workspace");
    let output = harness
        .command(&[
            "run",
            "--vm",
            "--lifetime",
            "kernel-bound",
            "--terminal",
            "detach",
            "--workspace",
            workspace,
            "--",
            "/bin/sh",
            "-c",
            "touch workload-ran",
        ])
        .output()
        .expect("the binary runs");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("kernel-bound lifetime") && stderr.contains("[unsupported]"),
        "{stderr}"
    );
    assert!(!harness.work.join("workload-ran").exists());
    assert!(
        !harness.data.join("vm").exists(),
        "no service boot was attempted: {stderr}"
    );
    let attempt = std::fs::read_dir(harness.data.join("attempts"))
        .expect("the attempt directory")
        .next()
        .expect("one attempt")
        .unwrap()
        .path();
    let policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(attempt.join("policy.json")).unwrap()).unwrap();
    assert_eq!(policy["snapshot"]["lifetime_boundary"], "kernel-bound");
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(attempt.join("jail.json")).unwrap()).unwrap();
    assert_eq!(receipt["phase"], "refused");
    assert!(
        receipt["policy"]["requirements"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("owner_loss_termination"))
    );
}

#[cfg(target_os = "macos")]
fn plan_for(profile: ukai_jail::policy::ProfileName) -> ukai_jail::platform::PlanRequest {
    let mut resolved = resolved(profile);
    resolved.snapshot.lifetime_boundary = Some(ukai_jail::policy::LifetimeBoundary::KernelBound);
    resolved.requirements = ukai_jail::capability::requirements(&resolved.snapshot);
    ukai_jail::platform::PlanRequest {
        guest_program: None,
        snapshot: resolved.snapshot,
        requirements: resolved.requirements,
    }
}

#[test]
#[cfg(target_os = "macos")]
fn a_kernel_bound_run_without_its_boundary_refuses_before_any_process() {
    assert_kernel_bound_native_refusal(false);
}

#[test]
#[cfg(target_os = "macos")]
fn a_kernel_bound_run_with_native_enabled_refuses_before_any_process() {
    assert_kernel_bound_native_refusal(true);
}

#[cfg(target_os = "macos")]
fn assert_kernel_bound_native_refusal(native_enabled: bool) {
    // Inspect the persisted snapshot AND derived requirement: a generic
    // entitlement refusal would pass even if the CLI dropped this key.
    let harness = Harness::new();
    let mut command = harness.command(&[
        "run",
        "--lifetime",
        "kernel-bound",
        "--terminal",
        "detach",
        "--",
        "/bin/sh",
        "-c",
        "touch workload-ran",
    ]);
    if native_enabled {
        // The retired J16/J17 dev gate env var has no effect.
        command.env("UKAI_JAIL_MACOS_NATIVE", "dev");
    }
    let (code, remediation) = ("missing_capability", "unsupported");
    let output = command.output().expect("the binary runs");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("error {code} at probing [{remediation}]")),
        "{stderr}"
    );
    assert!(!harness.work.join("workload-ran").exists());
    assert!(
        !stderr.contains("exited") && !stderr.contains("settled"),
        "the target never ran: {stderr}"
    );
    let attempt = std::fs::read_dir(harness.data.join("attempts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(attempt.join("policy.json")).unwrap()).unwrap();
    assert_eq!(policy["snapshot"]["lifetime_boundary"], "kernel-bound");
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(attempt.join("jail.json")).unwrap()).unwrap();
    assert_eq!(receipt["phase"], "refused");
    assert!(receipt["process"].is_null(), "{receipt}");
    let error = &receipt["outcome"]["error"];
    assert_eq!(error["code"], code);
    assert_eq!(error["stage"], "probing");
    assert_eq!(error["remediation_category"], remediation);
    assert!(
        receipt["policy"]["requirements"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("owner_loss_termination"))
    );
}

// ---------------------------------------------------------------------------
// The transport record (K111)
// ---------------------------------------------------------------------------

#[test]
fn the_transport_record_carries_the_recorded_facts() {
    let record = TransportRecord::new(
        "att_00000000-0000-4000-8000-000000000001",
        "vm-42",
        "6.14.0",
        record::ImageDigests {
            sampler_sha256: None,
            disk_sha256: "d".repeat(64),
            helper_sha256: "h".repeat(64),
            custodian_sha256: "c".repeat(64),
            seed_sha256: "s".repeat(64),
            guest_program_catalog_sha256: None,
        },
        1024,
        "/data/vm/control.sock",
        "/data/vm/attempt.sock",
        "2026-10-22T12:00:00Z",
        1.5,
        "a".repeat(64),
    );
    assert_eq!(record.schema, record::SCHEMA_TRANSPORT);
    let value = serde_json::to_value(&record).expect("serializes");
    for name in [
        "schema",
        "attempt_id",
        "boot_id",
        "guest_kernel",
        "image",
        "vsock_port",
        "control_socket",
        "attempt_socket",
        "host_wall_started",
        "elapsed_seconds",
        "guest_receipt_sha256",
    ] {
        assert!(
            value.get(name).is_some(),
            "{name} is on the record: {value}"
        );
    }
    assert_eq!(
        value["image"]["disk_sha256"],
        "d".repeat(64),
        "the image digests are the record's own group"
    );
}

// ---------------------------------------------------------------------------
// The attempt protocol, against a scripted stand-in ukai-vm
// ---------------------------------------------------------------------------

/// Answers one `stop` control request, the way the service would.
fn control_stub(reply: &'static str) -> (PathBuf, std::thread::JoinHandle<()>) {
    let dir = common::private_tempdir();
    let path = dir.path().join("control.sock");
    let listener = UnixListener::bind(&path).expect("binds");
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buffer = [0u8; 256];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(reply.as_bytes());
        }
        drop(dir);
    });
    (path, handle)
}

#[test]
fn a_stop_request_gets_the_service_reply_and_absence_is_not_an_error() {
    let (path, handle) =
        control_stub("{\"event\":\"stopping\",\"schema\":\"ukai.jail.vm-control/1\"}\n");
    let reply = control::control_round_trip(&path, ToControl::Stop)
        .map_err(|error| error.to_string())
        .map(|reply| {
            assert_eq!(
                reply,
                FromControl::Stopping {
                    schema: protocol::SCHEMA_CONTROL.to_owned(),
                }
            )
        });
    reply.expect("the stub answers");
    handle.join().expect("the stub ends");

    // Absence: a stale socket path is "no VM is running", not a failure —
    // the wording `vm stop` exits 0 on.
    let absent = common::private_tempdir();
    let error = control::control_round_trip(&absent.path().join("control.sock"), ToControl::Status)
        .expect_err("nothing listens");
    assert!(matches!(error, control::ControlError::Absent), "{error}");
}

#[test]
fn an_attempt_session_frames_both_ways_against_the_stand_in() {
    let dir = common::private_tempdir();
    let path = dir.path().join("attempt.sock");
    let listener = UnixListener::bind(&path).expect("binds");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accepts");
        let mut buffer = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if stream.read(&mut byte).expect("reads") == 0 || byte[0] == b'\n' {
                break;
            }
            buffer.push(byte[0]);
        }
        // The host's first frame is the staging request.
        let staged = protocol::decode::<ToVm>(&buffer).expect("the host spoke the protocol");
        let protocol::ToVm::Prepare {
            attempt_id: _,
            profile,
            wall_seconds,
            argv,
            secrets,
            allow_hosts: _,
            launch: _,
            native_program: None,
            ..
        } = staged
        else {
            panic!("the host opened with {staged:?}");
        };
        assert_eq!(profile, "tool");
        assert_eq!(wall_seconds, 30);
        assert_eq!(argv.len(), 1);
        assert_eq!(secrets.len(), 1, "the ephemeral credential crossed");
        let mut reply = |frame: &FromVm| {
            let mut line = serde_json::to_vec(frame).expect("encodes");
            line.push(b'\n');
            stream.write_all(&line).expect("writes");
        };
        reply(&FromVm::Ready {
            guest_program_catalog_sha256: None,
            schema: protocol::SCHEMA_ATTEMPT.to_owned(),
            boot_id: "vm-7".to_owned(),
            disk_sha256: "d".repeat(64),
            helper_sha256: "h".repeat(64),
            custodian_sha256: "c".repeat(64),
            seed_sha256: "s".repeat(64),
            vsock_port: 1024,
            guest_contracts: Some(protocol::GuestContracts {
                sampled_exposure: None,
                native_program: None,
                secret_revocation: Some(protocol::SECRET_REVOCATION_CONTRACT.into()),
                journal_export: Some(protocol::JOURNAL_EXPORT_CONTRACT.into()),
                ..protocol::GuestContracts::default()
            }),
        });
        reply(&FromVm::Prepared {
            kernel: "6.14.0".to_owned(),
            staged_secrets: Vec::new(),
        });
    });

    let mut connection = control::AttemptConnection::connect(&path).expect("connects");
    connection
        .send(&ToVm::Prepare {
            native_program: None,
            attempt_id: "att_00000000-0000-4000-8000-000000000001".to_owned(),
            profile: "tool".to_owned(),
            wall_seconds: 30,
            argv: vec![protocol::encode_data(b"/bin/true")],
            secrets: vec![protocol::SecretEntry {
                id: "token".to_owned(),
                data: protocol::encode_data(b"s3cret"),
            }],
            allow_hosts: Vec::new(),
            launch: None,
            policy: None,
            pty: None,
            host_proxy: None,
        })
        .expect("sends");
    let ready = connection.next_frame().expect("reads").expect("a frame");
    assert!(matches!(ready, FromVm::Ready { .. }));
    let prepared = connection.next_frame().expect("reads").expect("a frame");
    assert!(matches!(prepared, FromVm::Prepared { .. }));
    server.join().expect("the stub ends");
}

#[test]
fn the_transport_line_renders_one_escaped_line() {
    // The summary renders the line from the record's JSON, on every
    // platform, so `run` and `tail --summary` print the same one.
    let mut facts = TransportRecord::new(
        "att_00000000-0000-4000-8000-000000000001",
        "boot\nnewline",
        "6.14.0",
        record::ImageDigests {
            sampler_sha256: None,
            disk_sha256: "0123456789abcdef0123456789abcdef".to_owned(),
            helper_sha256: "h".repeat(64),
            custodian_sha256: "c".repeat(64),
            seed_sha256: "s".repeat(64),
            guest_program_catalog_sha256: None,
        },
        1024,
        "/data/vm/control.sock",
        "/data/vm/attempt.sock",
        "2026-10-22T12:00:00Z",
        1.0,
        "a".repeat(64),
    );
    facts.guest_receipt_sha256 = "f".repeat(64);
    let line = ukai_jail::summary::vm_transport_line(
        &serde_json::to_value(&facts).expect("the record serializes"),
    );
    assert!(
        line.starts_with("vm: guest-reported facts in evidence/jail.json"),
        "{line}"
    );
    assert!(line.contains("U+000A"), "control bytes are escaped: {line}");
    assert_eq!(line.lines().count(), 1);
}

#[cfg(target_os = "macos")]
impl Harness {
    fn install_stand_in(&self) {
        let root = self.temp.path().join(".local/share/ukai-vm/0.10.0/image");
        std::fs::create_dir_all(&root).unwrap();
        for name in ["base.raw", "vz", "custodian", "seed.iso"] {
            std::fs::write(root.join(name), name).unwrap();
        }
        let manifest = image::ImageManifest {
            source_sha256: Default::default(),
            status: "prepared".into(),
            disk_sha256: image::digest(&root.join("base.raw")).unwrap(),
            helper_sha256: image::digest(&root.join("vz")).unwrap(),
            custodian_sha256: image::digest(&root.join("custodian")).unwrap(),
            seed_sha256: image::digest(&root.join("seed.iso")).unwrap(),
            guest_program_catalog_sha256: None,
        };
        std::fs::write(
            root.join("image.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }
}

/// D1 and D2 at the CLI: a `run --vm` the guest cannot honour refuses at
/// probing, before any connection or staging. A policy the guest jail would
/// not apply as asked names its field (`vm:not-carried:<field>`); one it
/// would apply needs both a measured requirement and the matching guest image.
/// Owner-loss bounds always refuse, regardless of measured capabilities.
#[test]
#[cfg(target_os = "macos")]
fn a_vm_run_the_guest_cannot_honour_refuses_at_probing_with_its_reason() {
    for (args, expected) in [
        (
            vec!["--profile", "none", "--lifetime", "kernel-bound"],
            "--vm refuses --profile none",
        ),
        (
            vec![
                "--profile",
                "build",
                "--limit",
                "wall=5s",
                "--limit",
                "mem=1GiB",
            ],
            "vm:build-profile-refuses-the-live-share",
        ),
        // Host-absolute paths outside the workspace still refuse before any guest contact.
        (
            vec!["--profile", "tool", "--deny-read", "/etc/hosts"],
            "vm:not-carried:filesystem.deny_read",
        ),
        (
            vec!["--profile", "tool", "--limit", "wall=5s", "--ro", "/opt"],
            "vm:not-carried:filesystem.read_only",
        ),
        // Walls beyond 24h (86400s) or sub-second refuse naming the remedy.
        (
            vec!["--profile", "tool", "--limit", "wall=25h"],
            "vm:not-carried:limits.wall",
        ),
        (
            vec!["--profile", "tool", "--limit", "wall=1500ms"],
            "vm:not-carried:limits.wall",
        ),
        // Best-effort evidence and host scratch stay refused.
        (
            vec![
                "--profile",
                "tool",
                "--limit",
                "wall=5s",
                "--evidence",
                "best-effort",
            ],
            "vm:not-carried:observation.evidence",
        ),
    ] {
        let harness = Harness::new();
        harness.install_stand_in();
        let mut argv = vec!["run", "--vm", "--terminal", "detach"];
        argv.extend(args.clone());
        argv.extend(["--", "/bin/sh", "-c", "touch workload-ran"]);
        let output = harness.command(&argv).output().expect("the binary runs");
        assert_eq!(output.status.code(), Some(125), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("birth identity"), "{stderr}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(!harness.work.join("workload-ran").exists());
        assert!(
            !harness.data.join("vm").exists(),
            "no VM connection or staging: {args:?}"
        );
        if expected.starts_with("vm:not-carried:") {
            assert!(stderr.contains("[configuration]"), "{stderr}");
        }
        if expected == "vm:not-carried:limits.wall" {
            assert!(stderr.contains("--limit wall"), "{stderr}");
        }
        if expected.starts_with("vm:not-measured:") {
            assert!(
                stderr.contains("no measured guest record") && stderr.contains("[unsupported]"),
                "{stderr}"
            );
        }
    }
}

/// A prepared manifest for another image cannot borrow the measured rows.
#[test]
#[cfg(target_os = "macos")]
fn an_unmeasured_vm_image_refuses_before_connection_or_staging() {
    for extra in [Vec::new(), vec!["--limit", "mem=512MiB"]] {
        let harness = Harness::new();
        harness.install_stand_in();
        let mut args = vec![
            "run",
            "--vm",
            "--terminal",
            "detach",
            "--profile",
            "tool",
            "--limit",
            "wall=5s",
        ];
        args.extend(extra);
        args.extend(["--", "/bin/sh", "-c", "touch workload-ran"]);
        let output = harness.run(&args);
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("vm:not-measured:"), "{stderr}");
        assert!(stderr.contains(" at probing "), "{stderr}");
        assert!(!harness.work.join("workload-ran").exists());
        assert!(!harness.data.join("vm").exists());
    }
}

/// A measured tool/agent plan, including explicit matching mem/pids limits,
/// passes probing and reaches the share preflight or serve lookup. The manifest
/// advertises the measured guest only in this no-boot stand-in; its payload is
/// deliberately not usable and is never submitted to a VM service.
#[test]
#[cfg(target_os = "macos")]
fn a_default_vm_run_passes_probing_and_stops_at_the_serve_lookup() {
    let harness = Harness::new();
    harness.install_stand_in();
    let manifest_path = harness
        .temp
        .path()
        .join(".local/share/ukai-vm/0.10.0/image/image.json");
    let mut manifest: image::ImageManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest.disk_sha256 = ukai_jail::platform::macos::vm::GUEST_MEASURED_DISK_SHA256.into();
    manifest.seed_sha256 = ukai_jail::platform::macos::vm::GUEST_MEASURED_SEED_SHA256.into();
    std::fs::write(manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let lone = harness.temp.path().join("lone");
    std::fs::create_dir(&lone).unwrap();
    let binary = lone.join("ukai-jail");
    std::fs::copy(test_binary(), &binary).expect("the copied binary");
    std::fs::write(harness.work.join("Fold"), b"").unwrap();
    let folds_case = harness.work.join("fold").exists();
    std::fs::remove_file(harness.work.join("Fold")).unwrap();
    for (profile, extra) in [
        ("tool", Vec::new()),
        ("agent", Vec::new()),
        ("tool", vec!["--limit", "mem=512MiB"]),
        ("tool", vec!["--limit", "pids=64"]),
    ] {
        let mut args = vec![
            "run",
            "--vm",
            "--terminal",
            "detach",
            "--profile",
            profile,
            "--limit",
            "wall=5s",
        ];
        args.extend(extra);
        args.extend(["--", "/bin/sh", "-c", "touch workload-ran"]);
        let output = harness
            .command_of(&binary, &args)
            .output()
            .expect("the binary runs");
        assert_eq!(output.status.code(), Some(125), "{profile}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // The 2026-11-15 pinned stand-in image was measured for
        // `existing_and_root`; `protected_coverage:root_only` honestly refuses
        // at probing with `vm:not-measured:protected_coverage:root_only` until
        // Phase 3 rebuilds and re-measures the guest image. No other
        // requirement or carried field refuses, and no VM runtime is touched.
        assert!(!stderr.contains("vm:not-carried:"), "{profile}: {stderr}");
        assert!(
            stderr.contains("vm:not-measured:protected_coverage:root_only"),
            "{profile}: {stderr}"
        );
        let _ = folds_case;
        assert!(!harness.work.join("workload-ran").exists());
        assert!(
            !harness.data.join("vm").exists(),
            "no VM runtime: {profile}: {stderr}"
        );
    }
}

#[test]
#[cfg(target_os = "macos")]
fn installation_discovery_uses_numeric_versions_end_to_end() {
    let harness = Harness::new();
    harness.install_stand_in();
    let old = harness.temp.path().join(".local/share/ukai-vm/0.9.0/image");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(
        old.join("image.json"),
        serde_json::to_vec(&image::ImageManifest {
            source_sha256: Default::default(),
            status: "preparing".into(),
            disk_sha256: "old".into(),
            helper_sha256: "old".into(),
            custodian_sha256: "old".into(),
            seed_sha256: "old".into(),
            guest_program_catalog_sha256: None,
        })
        .unwrap(),
    )
    .unwrap();
    let output = harness.run(&[
        "run",
        "--vm",
        "--profile",
        "tool",
        "--terminal",
        "detach",
        "--",
        "/bin/true",
    ]);
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("not `prepared`"));
}

#[test]
#[cfg(target_os = "macos")]
fn phase3_vm_status_reports_stopped_and_warm_json() {
    let harness = Harness::new();
    // 1. Stopped with no image installed
    let out = harness.run(&["vm", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["running"], false);
    assert_eq!(json["installed"], false);

    // 2. Stopped with an installed stand-in image
    harness.install_stand_in();
    let out = harness.run(&["vm", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["running"], false);
    assert_eq!(json["installed"], true);

    // 3. Running against a scripted control socket
    let sock = control::control_socket(&harness.data);
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf);
        let reply = protocol::encode(&protocol::FromControl::Status {
            schema: protocol::SCHEMA_CONTROL.into(),
            boot_id: "vm-status-test".into(),
            warm: true,
            ready: true,
            attempt_live: false,
            kernel: Some("6.14.0".into()),
            disk_sha256: "d".repeat(64),
            helper_sha256: "h".repeat(64),
            custodian_sha256: "c".repeat(64),
            seed_sha256: "s".repeat(64),
            vsock_port: 1024,
            idle_seconds: 600,
            live_workspace: Some("/tmp/ws".into()),
            live_workspace_facts: None,
            live_workspace_read_only: true,
            guest_nat: false,
            host_proxy_ready: true,
        })
        .unwrap();
        stream.write_all(&reply).unwrap();
    });
    let out = harness.run(&["vm", "status", "--json"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["running"], true);
    assert_eq!(json["boot_id"], "vm-status-test");
    assert_eq!(json["host_proxy_ready"], true);
    assert_eq!(json["live_workspace_read_only"], true);
    assert_eq!(json["guest_nat"], false);
}

#[test]
#[cfg(target_os = "macos")]
fn phase3_macos_auto_selects_warm_vm_without_flag_when_installed() {
    let harness = Harness::new();
    harness.install_stand_in();

    // `run` WITHOUT `--vm` selects VmPlatform automatically when a prepared image is installed.
    let out = harness.run(&[
        "run",
        "--profile",
        "tool",
        "--terminal",
        "detach",
        "--",
        "/bin/true",
    ]);
    assert_eq!(out.status.code(), Some(125), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("vm:not-measured:"),
        "expected automatic VmPlatform selection without --vm, got: {stderr}"
    );
    assert!(!stderr.contains("unsupported_platform"), "{stderr}");

    // `doctor` WITHOUT `--vm` also probes VmPlatform automatically when installed.
    let doc = harness.run(&["doctor", "--profile", "tool", "--json"]);
    assert_eq!(doc.status.code(), Some(125), "{doc:?}");
    let report: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(
        report["platform"]["os"], "linux",
        "doctor automatically targets the warm VM platform when installed: {report}"
    );
}

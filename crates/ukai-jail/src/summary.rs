//! The end-of-run summary (J13): a few lines computed only from an attempt's
//! final receipt and its journal.
//!
//! `docs/specs/jail-launch-and-summary.md` §4. [`summary`] is a pure function
//! of the parsed `jail.json` and the bytes of `trace.ndjson` (or the reason
//! there are none): it reads nothing else, keeps no state and counts nothing
//! on the side, so anyone holding the two files can recompute it. The lines
//! `run` prints on a terminal, the lines `tail --summary` prints and the
//! `ukai.jail.summary/1` object `tail --summary --json` prints are renderings
//! of the one [`Summary`] it returns, never separate computations.
//!
//! A `--vm` attempt (J18) is summarized from its verified guest receipt
//! instead, read beside the host receipt and checked against the transport
//! record's digest, with no journal to count from; its terminal form adds the
//! transport line ([`summarize_attempt`]).
//!
//! Every line keeps the honesty invariant: a number is printed only where
//! the evidence supports it. A class's numbers are exact only when the class
//! is active and its complete journal agrees with the receipt's count
//! (`/coverage/<class>/observed_count`); a degraded class or an incomplete
//! journal makes every number a lower bound (`at least`); a class that was
//! not observed prints `not observed`, never `0`; a journal that disagrees
//! with its receipt prints the disagreement and no number. Nothing about
//! reads or file contents is printed, because neither is observed.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::records::escape_control;

/// The identifier of the `tail --summary --json` record, whose schema is
/// `docs/specs/jail-v1/jail-summary.schema.json`.
pub const SCHEMA_SUMMARY: &str = "ukai.jail.summary/1";

/// The largest journal the summary scans (initial, §4.1). A larger one is
/// not read: the lines that need it say so, and the receipt-only lines
/// still print.
pub const SCAN_CAP: u64 = 16 * 1024 * 1024;

/// Entries a terminal list shows before `+N more` (§4.1).
pub const TERMINAL_LIST: usize = 5;

/// Entries a JSON list keeps before counting the rest as `omitted` (§4.5).
pub const JSON_LIST: usize = 64;

/// Every terminal line starts with this, as the receipt line does.
pub const PREFIX: &str = "ukai-jail: ";

/// The most lines the terminal form prints, the receipt line included (§4.1;
/// 9 since J14's `state` line, jail-interactive-sessions.md §5).
pub const MAX_TERMINAL_LINES: usize = 9;

/// The six coverage classes, in the receipt's order (jail-v1 §11.4).
const CLASSES: [&str; 6] = ["exec", "fs.write", "fs.deny", "net", "proxy.net", "limits"];

/// The classes the audit source counts: what `observe on` adds.
const AUDIT_CLASSES: [&str; 4] = ["exec", "fs.write", "fs.deny", "net"];

/// The journal the summary was given, or why there is none.
#[derive(Clone, Copy, Debug)]
pub enum Journal<'a> {
    /// The local `trace.ndjson`, whole (at most [`SCAN_CAP`] bytes).
    Bytes(&'a [u8]),
    /// The local journal is larger than [`SCAN_CAP`]: its size in bytes.
    NotScanned(u64),
    /// No local journal exists: none was kept (`--trace-fd` streams the
    /// events to a descriptor instead, jail-v1 §13.3), or it was removed.
    Absent,
    /// A local journal exists and could not be read.
    Unreadable,
    /// An older `--vm` attempt that exported no guest journal. The host's
    /// transport journal holds none of the guest's events and counts nothing.
    Guest,
}

/// What the journal established, as the summary reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JournalState {
    /// Every line is a frame, and the last is the `jail.receipt` note of this
    /// very receipt (jail-v1 §13.3).
    Complete,
    /// Read, but not complete: a partial or corrupt line, or no final note
    /// naming this receipt. Every count from it is a lower bound.
    Incomplete,
    /// Over the scan cap, by its size in bytes.
    NotScanned(u64),
    /// No local journal.
    Absent,
    /// A local journal that could not be read.
    Unreadable,
    /// An older `--vm` attempt without a guest-journal export; its `journal`
    /// value is `absent`.
    Guest,
}

impl JournalState {
    /// The `journal` value of `ukai.jail.summary/1`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            JournalState::Complete => "complete",
            JournalState::Incomplete => "incomplete",
            JournalState::NotScanned(_) => "not_scanned",
            JournalState::Absent | JournalState::Guest => "absent",
            JournalState::Unreadable => "unreadable",
        }
    }

    /// Why there are no journal counts, when there are none.
    fn missing(self) -> Option<String> {
        match self {
            JournalState::Complete | JournalState::Incomplete => None,
            JournalState::NotScanned(bytes) => Some(format!(
                "journal not scanned ({} MiB)",
                bytes.div_ceil(1024 * 1024)
            )),
            // The attempt directory cannot say why (`--trace-fd`, or a
            // removed file), and a live run and a later `tail --summary`
            // must print the same words, so neither says more.
            JournalState::Absent => Some("no local journal".to_owned()),
            JournalState::Unreadable => Some("journal unreadable".to_owned()),
            JournalState::Guest => Some("the guest's journal is not exported".to_owned()),
        }
    }
}

/// One summary line: its name, its text without [`PREFIX`], and the facts
/// behind the text.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    /// `status`, `workspace`, `network`, `credentials`, `state`, `evidence`,
    /// `limits` or `cleanup`.
    pub line: &'static str,
    /// The terminal text, every evidence string in it escaped.
    pub text: String,
    /// The numbers and states the text was written from.
    pub facts: Value,
}

/// The summary of one attempt.
#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    /// The receipt's `attempt_id`, as recorded.
    pub attempt_id: String,
    /// `sha256:` over the receipt's RFC 8785 canonical bytes, the name the
    /// journal's receipt notes carry; `None` for a receipt that cannot be
    /// canonicalized.
    pub receipt_digest: Option<String>,
    /// What the journal established.
    pub journal: JournalState,
    /// The lines, in print order.
    pub lines: Vec<Line>,
    /// J18 (jail-macos.md §6): the transport line of a `--vm` attempt,
    /// printed after the lines and before the receipt line. It is not one
    /// of the `ukai.jail.summary/1` lines.
    pub transport: Option<String>,
    /// Isolated overlay manifest loaded from `<attempt>/overlay.json` by
    /// [`summarize_attempt`], if this attempt ran with `--isolate`.
    pub overlay: Option<crate::overlay::OverlayManifest>,
    /// Actionable terminal-only `next:` hints computed by [`summarize_attempt`]
    /// (for isolated `diff`/`apply`/`discard` and proxy-denied hosts).
    pub next_hints: Vec<String>,
}

impl Summary {
    /// The terminal form: one `ukai-jail: ` line per summary line, then any
    /// transport/next lines, then the receipt line, which stays last.
    #[must_use]
    pub fn terminal(&self, receipt_path: &Path) -> Vec<String> {
        let mut lines: Vec<String> = self
            .lines
            .iter()
            .map(|line| {
                if line.line == "workspace"
                    && let Some(overlay) = &self.overlay
                {
                    format!("{PREFIX}{}", format_overlay_workspace_line(overlay))
                } else {
                    format!("{PREFIX}{}", line.text)
                }
            })
            .collect();
        if let Some(transport) = &self.transport {
            lines.push(format!("{PREFIX}{transport}"));
        }
        if !self.next_hints.is_empty()
            && (self.overlay.is_some() || lines.len() + 2 <= MAX_TERMINAL_LINES)
        {
            lines.push(format!("{PREFIX}next: {}", self.next_hints.join(" · ")));
        }
        lines.push(format!(
            "{PREFIX}receipt {}",
            escape_control(&receipt_path.display().to_string())
        ));
        lines
    }

    /// The `ukai.jail.summary/1` form.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "schema": SCHEMA_SUMMARY,
            "attempt_id": self.attempt_id,
            "receipt_digest": self.receipt_digest,
            "journal": self.journal.as_str(),
            "lines": self.lines.iter().map(|line| json!({
                "line": line.line,
                "text": line.text,
                "facts": line.facts,
            })).collect::<Vec<_>>(),
        })
    }
}

/// [`Summary::to_json`] as text a terminal can show safely. JSON already
/// escapes C0 inside strings (a raw C0 character in the output is the
/// pretty-printer's own line break); this also writes DEL, C1 and the bidi
/// controls that [`escape_control`] escapes as `\uXXXX`. Those characters can
/// only occur inside JSON strings, where the escape denotes the same
/// character, so the value is unchanged and only its spelling is.
#[must_use]
pub fn json_text(value: &Value) -> String {
    let raw = serde_json::to_string_pretty(value).unwrap_or_default();
    let mut out = String::with_capacity(raw.len());
    for character in raw.chars() {
        let escaped = u32::from(character) >= 0x7f
            && escape_control(character.encode_utf8(&mut [0; 4])).len() != character.len_utf8();
        if escaped {
            let _ = write!(out, "\\u{:04x}", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The journal scan
// ---------------------------------------------------------------------------

/// A JSON string borrowed from the frame's bytes, or owned only when it
/// holds an escape: a frame's strings are read without an allocation each.
struct Str<'a>(Cow<'a, str>);

impl std::ops::Deref for Str<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Str<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> serde::de::Visitor<'de> for Visit<'a> {
            type Value = Str<'a>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(self, text: &'de str) -> Result<Str<'a>, E> {
                Ok(Str(Cow::Borrowed(text)))
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Str<'a>, E> {
                Ok(Str(Cow::Owned(text.to_owned())))
            }
        }
        deserializer.deserialize_str(Visit(std::marker::PhantomData))
    }
}

/// The parts of one journal frame the summary reads. Every other field is
/// skipped unparsed and every string is borrowed where it can be, which
/// keeps an A01-sized journal within the cost budget.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Frame<'a> {
    #[serde(borrow)]
    attempt_id: Option<Str<'a>>,
    #[serde(borrow)]
    source: Option<Str<'a>>,
    source_seq: Option<u64>,
    #[serde(borrow)]
    operation: Option<Str<'a>>,
    #[serde(borrow)]
    decision: Option<Str<'a>>,
    #[serde(borrow)]
    monotonic_ns: Option<Str<'a>>,
    outcome: Option<FrameOutcome>,
    #[serde(borrow)]
    fields: Option<FrameFields<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FrameOutcome {
    ok: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FrameFields<'a> {
    #[serde(borrow)]
    kind: Option<Str<'a>>,
    #[serde(borrow)]
    transition: Option<Str<'a>>,
    #[serde(borrow)]
    phase: Option<Str<'a>>,
    #[serde(borrow)]
    receipt_digest: Option<Str<'a>>,
    #[serde(borrow)]
    action: Option<Str<'a>>,
    #[serde(borrow)]
    observation: Option<Str<'a>>,
    #[serde(borrow)]
    attempted_operation: Option<Str<'a>>,
    #[serde(borrow)]
    destination: Option<Str<'a>>,
    #[serde(borrow)]
    reason: Option<Str<'a>>,
    #[serde(borrow)]
    credential_id: Option<Str<'a>>,
    uses_recorded: Option<bool>,
    #[serde(borrow)]
    credentials: Option<Vec<Str<'a>>>,
    #[serde(borrow)]
    credentials_unconfirmed: Option<Vec<Str<'a>>>,
    #[serde(borrow)]
    syscall: Option<Str<'a>>,
    #[serde(borrow)]
    path: Option<FramePath<'a>>,
    #[serde(borrow)]
    path2: Option<FramePath<'a>>,
}

/// An event path (`$defs/path`): its kind, its value when it is named, and
/// the reason a digest or an unavailable path gives.
#[derive(Deserialize)]
struct FramePath<'a> {
    #[serde(borrow)]
    kind: Str<'a>,
    #[serde(borrow, default)]
    value: Option<PathValue<'a>>,
    #[serde(borrow, default)]
    reason: Option<Str<'a>>,
}

/// A path's name (`$defs/native_string`): UTF-8 text, or the base64 of
/// bytes that are not UTF-8.
enum PathValue<'a> {
    Text(Str<'a>),
    Encoded(String),
}

impl<'de: 'a, 'a> Deserialize<'de> for PathValue<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> serde::de::Visitor<'de> for Visit<'a> {
            type Value = PathValue<'a>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a native string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                text: &'de str,
            ) -> Result<PathValue<'a>, E> {
                Ok(PathValue::Text(Str(Cow::Borrowed(text))))
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<PathValue<'a>, E> {
                Ok(PathValue::Text(Str(Cow::Owned(text.to_owned()))))
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<PathValue<'a>, M::Error> {
                let (mut encoding, mut data) = (None::<String>, None::<String>);
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "encoding" => encoding = Some(map.next_value()?),
                        "data" => data = Some(map.next_value()?),
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                match (encoding.as_deref(), data) {
                    (Some("base64"), Some(data)) => Ok(PathValue::Encoded(data)),
                    _ => Err(serde::de::Error::custom("not a native string")),
                }
            }
        }
        deserializer.deserialize_any(Visit(std::marker::PhantomData))
    }
}

impl<'a> FramePath<'a> {
    /// The name of a named workspace path.
    fn workspace(&self) -> Option<&PathValue<'a>> {
        if &*self.kind != "workspace_relative" {
            return None;
        }
        self.value.as_ref()
    }

    /// Whether the event recorded no name for this path (§4.2's unnamed:
    /// `unavailable`, or a `digest` other than vendor state's or a standard
    /// device's). A `vendor_state` digest is below a root the jail made for
    /// the agent's own state, and a `standard_device` one is a device the
    /// kernel said the open reached (`/dev/null` and its kin): neither is any
    /// more a workspace path than a scratch one.
    fn unnamed(&self) -> bool {
        match &*self.kind {
            "unavailable" => true,
            "digest" => !matches!(
                self.reason.as_deref(),
                Some("vendor_state" | "standard_device")
            ),
            _ => false,
        }
    }
}

/// A path seen opened for writing.
const OPENED: u8 = 1;
/// A path seen on either side of a rename.
const RENAMED: u8 = 2;
/// A path seen removed.
const REMOVED: u8 = 4;
/// A native notification confirmed a modification, not an open.
const MODIFIED: u8 = 8;
/// A native notification confirmed creation of a directory entry.
const CREATED: u8 = 16;
/// A native notification confirmed a metadata change.
const METADATA: u8 = 32;
const NATIVE_CHANGES: u8 = MODIFIED | CREATED | METADATA;

/// Distinct named workspace paths, each with the ways it was seen. A name is
/// allocated once, the first time it is seen.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Paths<'a> {
    /// By UTF-8 name.
    text: std::collections::HashMap<Cow<'a, str>, u8>,
    /// By the base64 of a name that is not UTF-8.
    encoded: std::collections::HashMap<String, u8>,
}

impl<'a> Paths<'a> {
    fn mark(&mut self, name: &PathValue<'a>, how: u8) {
        match name {
            PathValue::Text(text) => *self.text.entry(text.0.clone()).or_insert(0) |= how,
            PathValue::Encoded(data) => {
                if let Some(value) = self.encoded.get_mut(data.as_str()) {
                    *value |= how;
                } else {
                    self.encoded.insert(data.clone(), how);
                }
            }
        }
    }

    /// Distinct paths seen in the way `how`.
    fn count(&self, how: u8) -> u64 {
        self.text
            .iter()
            .map(|(key, value)| (key.as_ref(), value))
            .chain(
                self.encoded
                    .iter()
                    .map(|(key, value)| (key.as_str(), value)),
            )
            // The empty relative name denotes the workspace directory itself.
            // Describe native root changes separately from entries inside it.
            .filter(|(name, seen)| {
                (how & NATIVE_CHANGES == 0 || !name.is_empty()) && **seen & how != 0
            })
            .count() as u64
    }

    fn root_changed(&self, how: u8) -> bool {
        self.text
            .get("")
            .into_iter()
            .chain(self.encoded.get(""))
            .any(|seen| seen & how != 0)
    }

    fn len(&self) -> usize {
        self.text.len() + self.encoded.len()
    }

    /// The first `limit` paths in a stable order (UTF-8 names sorted, then
    /// the others), each in the event schema's `{kind, value}` form.
    fn listed(&self, limit: usize) -> Vec<Value> {
        let mut text: Vec<&str> = self.text.keys().map(AsRef::as_ref).collect();
        if text.len() > limit {
            text.select_nth_unstable(limit);
            text.truncate(limit);
        }
        text.sort_unstable();
        let mut encoded: Vec<&str> = self.encoded.keys().map(AsRef::as_ref).collect();
        let remaining = limit - text.len();
        if encoded.len() > remaining {
            encoded.select_nth_unstable(remaining);
            encoded.truncate(remaining);
        }
        encoded.sort_unstable();
        text.into_iter()
            .map(|name| json!({"kind": "workspace_relative", "value": name}))
            .chain(encoded.into_iter().map(|data| {
                json!({
                    "kind": "workspace_relative",
                    "value": {"encoding": "base64", "data": data},
                })
            }))
            .take(limit)
            .collect()
    }
}

/// The paths a successful write-class result wrote (§4.2): both sides of a
/// rename; of a directory-entry creation, only the entry it created, by
/// `fields.syscall`: a hard link's new name (`path2`: its `path` is an
/// existing file given a name, not written) and a symlink's link (`path`:
/// its `path2` is the target, a string the call stores without touching);
/// and `path` of every other result. `None` for a creation with a second
/// path and a call that is neither: which path is the new entry is not
/// established. A slot is `None` where the result recorded no such path.
fn written<'f, 'a>(
    operation: &str,
    fields: &'f FrameFields<'a>,
) -> Option<impl Iterator<Item = Option<&'f FramePath<'a>>> + Clone> {
    let (path, path2) = (fields.path.as_ref(), fields.path2.as_ref());
    if fields.observation.as_deref() == Some("es_notify") {
        match fields.action.as_deref() {
            Some("cloned" | "copied") => return Some(std::iter::once(path2).chain(None)),
            Some("exchanged") => return Some(std::iter::once(path).chain(Some(path2))),
            _ => {}
        }
    }
    match (operation, fields.syscall.as_deref()) {
        ("fs.rename", _) => Some(std::iter::once(path).chain(Some(path2))),
        ("fs.create", _) if fields.action.as_deref() == Some("hard_link_created") => {
            Some(std::iter::once(path2).chain(None))
        }
        ("fs.create", Some("link" | "linkat")) => Some(std::iter::once(path2).chain(None)),
        ("fs.create", Some("symlink" | "symlinkat")) => Some(std::iter::once(path).chain(None)),
        ("fs.create", _) if path2.is_some() => None,
        _ => Some(std::iter::once(path).chain(None)),
    }
}

/// The class a frame is counted under, as the producer counts it
/// (`ClosedOperation::coverage_class`, and the proxy's own class): `None`
/// for a frame no coverage count includes. `limits` hits are counted from
/// cgroup counters, not journal frames, so no frame is a `limits` frame.
fn class_of(source: &str, operation: &str) -> Option<&'static str> {
    match (source, operation) {
        ("audit", "proc.exec" | "proc.exit") => Some("exec"),
        ("audit", "fs.create" | "fs.write" | "fs.rename" | "fs.unlink") => Some("fs.write"),
        ("audit", "fs.deny") => Some("fs.deny"),
        ("audit", "net.connect") => Some("net"),
        ("proxy", "net.connect") => Some("proxy.net"),
        _ => None,
    }
}

/// Network results for one destination.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Allowed {
    results: u64,
    connect_failed: u64,
}

/// Everything one pass over the journal's frames counted.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Scan<'a> {
    /// Frames per class (the K47 totals).
    class_counts: BTreeMap<&'static str, u64>,
    /// Distinct workspace paths opened for writing, renamed (either side)
    /// and removed.
    paths: Paths<'a>,
    /// Successful write-class results with a written path that has no name.
    unnamed: u64,
    /// `fs.deny` results whose attempted operation is a file write.
    refused: u64,
    /// Proxy results allowed by policy, by destination (`None`: the request
    /// named none).
    allowed: BTreeMap<Option<String>, Allowed>,
    /// Proxy results denied, by destination and reason.
    denied: BTreeMap<(Option<String>, String), u64>,
    /// Proxy results whose `fields.credentials` names each id.
    uses: BTreeMap<String, u64>,
    /// Proxy results whose `fields.credentials_unconfirmed` names each id:
    /// a head begun and not confirmed sent, which may have carried it.
    unconfirmed: BTreeMap<String, u64>,
    /// Credential ids whose lifecycle notes say this build records uses.
    uses_recorded: BTreeSet<String>,
    /// Each credential's distinct lifecycle transitions, in journal order.
    transitions: BTreeMap<String, Vec<String>>,
    /// Proxy results denied for a `credential_*` reason.
    credential_refusals: u64,
    /// The first `exec_confirmed` lifecycle note's clock.
    exec_confirmed_ns: Option<u128>,
    /// The last `settled` receipt note's clock.
    settled_ns: Option<u128>,
    /// The last frame's `(phase, receipt_digest)` when it is a receipt note.
    last_receipt_note: Option<(String, String)>,
    /// Each source's last `source_seq`.
    last_seq: BTreeMap<String, u64>,
    /// Whether a `trace_transport_loss` note has been read: from it on, a
    /// missing sequence number is a recorded loss (jail-v1 §13.1).
    loss_recorded: bool,
    /// A sequence number was skipped before any recorded loss: a frame is
    /// missing that nothing says was lost, so the journal is not complete.
    unrecorded_hole: bool,
    /// Whether a line that is not a frame was met (a partial final line, a
    /// line that is not a JSON object, or one over [`crate::journal::FRAME_MAX`]).
    /// Nothing from that line on is counted.
    broken: bool,
}

mod write_layout;

fn scan_into<'a>(scan: &mut Scan<'a>, bytes: &'a [u8], attempt_id: &str) {
    let mut frames = crate::journal::frames(bytes);
    for line in frames.by_ref() {
        // A frame is one JSON object (jail-v1 §13.3). The derived parser
        // would also take an array for the struct, so the shape is checked
        // first.
        let object = line.trim_ascii_start().first() == Some(&b'{');
        let parsed = (object && line.len() < crate::journal::FRAME_MAX)
            .then(|| serde_json::from_slice::<Frame<'_>>(line).ok())
            .flatten();
        let Some(frame) = parsed else {
            scan.broken = true;
            return;
        };
        // A frame of another attempt is not this attempt's evidence.
        if frame.attempt_id.as_deref() != Some(attempt_id) {
            scan.broken = true;
            return;
        }
        // jail-v1 §13.1: one writer numbers each source from 1, strictly
        // increasing. A number that does not increase is a repeated or
        // reordered frame, which no conforming writer produces: nothing from
        // it on is counted, so a repeat can never inflate a lower bound.
        if !scan.sequenced(&frame) {
            scan.broken = true;
            return;
        }
        scan.add(&frame);
    }
    scan.broken = frames.torn();
}

impl<'a> Scan<'a> {
    /// Checks `frame`'s sequence number against its source's last one and
    /// records it: false when it does not increase (or is missing). A skipped
    /// number before any recorded transport loss marks the journal
    /// incomplete without stopping the count.
    fn sequenced(&mut self, frame: &Frame<'_>) -> bool {
        let Some(seq) = frame.source_seq else {
            return false;
        };
        let source = frame.source.as_deref().unwrap_or("");
        if source == "wrapper"
            && frame.operation.as_deref() == Some("note")
            && frame.fields.as_ref().is_some_and(|fields| {
                fields.kind.as_deref() == Some("coverage_gap")
                    && fields.reason.as_deref() == Some("trace_transport_loss")
            })
        {
            self.loss_recorded = true;
        }
        let last = self.last_seq.get(source).copied().unwrap_or(0);
        if seq <= last {
            return false;
        }
        if seq != last + 1 && !self.loss_recorded {
            self.unrecorded_hole = true;
        }
        if let Some(known) = self.last_seq.get_mut(source) {
            *known = seq;
        } else {
            self.last_seq.insert(source.to_owned(), seq);
        }
        true
    }

    fn add(&mut self, frame: &Frame<'a>) {
        let source = frame.source.as_deref().unwrap_or("");
        let operation = frame.operation.as_deref().unwrap_or("");
        let empty;
        let fields = match &frame.fields {
            Some(fields) => fields,
            None => {
                empty = FrameFields::default();
                &empty
            }
        };
        self.last_receipt_note = None;
        if let Some(class) = class_of(source, operation) {
            *self.class_counts.entry(class).or_insert(0) += 1;
        }
        let ok = frame.outcome.as_ref().and_then(|outcome| outcome.ok);
        match (source, operation) {
            ("audit", "fs.create" | "fs.write" | "fs.rename" | "fs.unlink") if ok == Some(true) => {
                self.add_write(operation, fields);
            }
            ("audit", "fs.deny") => {
                if matches!(
                    fields.attempted_operation.as_deref(),
                    Some("fs.create" | "fs.write" | "fs.rename" | "fs.unlink")
                ) {
                    self.refused += 1;
                }
            }
            ("proxy", "net.connect") => self.add_proxy(frame, fields),
            ("wrapper", "note") => self.add_note(frame, fields),
            ("wrapper", "jail.receipt") => {
                if fields.phase.as_deref() == Some("settled") {
                    self.settled_ns = clock(frame).or(self.settled_ns);
                }
                if let (Some(phase), Some(digest)) = (&fields.phase, &fields.receipt_digest) {
                    self.last_receipt_note = Some((phase.to_string(), digest.to_string()));
                }
            }
            _ => {}
        }
    }

    fn add_write(&mut self, operation: &str, fields: &FrameFields<'a>) {
        if operation == "fs.write"
            && !matches!(
                fields.action.as_deref(),
                Some("opened_for_mutation" | "truncated" | "modified" | "metadata_changed")
            )
            && !(fields.observation.as_deref() == Some("es_notify")
                && matches!(fields.action.as_deref(), Some("copied" | "exchanged")))
        {
            return;
        }
        let Some(written) = written(operation, fields) else {
            // Which of the two paths is the new entry is not established, so
            // neither is named, and the result is one the line cannot name.
            self.unnamed += 1;
            return;
        };
        // A path the result did not record is no more named than one it
        // recorded without a name.
        if written
            .clone()
            .any(|path| path.is_none_or(FramePath::unnamed))
        {
            self.unnamed += 1;
        }
        let how = match operation {
            "fs.rename" => RENAMED,
            "fs.unlink" => REMOVED,
            _ => match fields.action.as_deref() {
                Some("cloned") if fields.observation.as_deref() == Some("es_notify") => CREATED,
                Some("copied" | "exchanged")
                    if fields.observation.as_deref() == Some("es_notify") =>
                {
                    MODIFIED
                }
                Some("modified") => MODIFIED,
                Some("metadata_changed") => METADATA,
                Some("hard_link_created" | "created") => CREATED,
                Some("truncated") if fields.observation.as_deref() == Some("es_notify") => MODIFIED,
                // Preserve the shipped Linux syscall summary vocabulary.
                _ => OPENED,
            },
        };
        for path in written.flatten() {
            if let Some(name) = path.workspace() {
                self.paths.mark(name, how);
            }
        }
    }

    fn add_proxy(&mut self, frame: &Frame<'_>, fields: &FrameFields<'_>) {
        let destination = fields.destination.as_deref().map(str::to_owned);
        let reason = fields.reason.as_deref().unwrap_or("");
        match frame.decision.as_deref() {
            Some("allow") => {
                let entry = self.allowed.entry(destination).or_default();
                entry.results += 1;
                if frame.outcome.as_ref().and_then(|outcome| outcome.ok) != Some(true) {
                    entry.connect_failed += 1;
                }
            }
            _ => {
                *self
                    .denied
                    .entry((destination, reason.to_owned()))
                    .or_insert(0) += 1;
            }
        }
        // A refusal is a request the proxy denied for a credential reason;
        // one it allowed and sent, then ended for one (a revocation in
        // flight), was a use, not a refusal.
        if frame.decision.as_deref() == Some("deny") && reason.starts_with("credential_") {
            self.credential_refusals += 1;
        }
        for (ids, counts) in [
            (&fields.credentials, &mut self.uses),
            (&fields.credentials_unconfirmed, &mut self.unconfirmed),
        ] {
            let distinct: BTreeSet<&str> = ids.iter().flatten().map(|id| &**id).collect();
            for id in distinct {
                *counts.entry(id.to_owned()).or_insert(0) += 1;
            }
        }
    }

    fn add_note(&mut self, frame: &Frame<'_>, fields: &FrameFields<'_>) {
        match fields.kind.as_deref() {
            Some("lifecycle") if fields.transition.as_deref() == Some("exec_confirmed") => {
                if self.exec_confirmed_ns.is_none() {
                    self.exec_confirmed_ns = clock(frame);
                }
            }
            Some("credential") => {
                let Some(id) = fields.credential_id.as_deref() else {
                    return;
                };
                if fields.uses_recorded == Some(true) {
                    self.uses_recorded.insert(id.to_owned());
                }
                if let Some(transition) = fields.transition.as_deref() {
                    let seen = self.transitions.entry(id.to_owned()).or_default();
                    if !seen.iter().any(|known| known == transition) {
                        seen.push(transition.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
}

/// A frame's `monotonic_ns`, one supervisor clock for every source.
fn clock(frame: &Frame<'_>) -> Option<u128> {
    frame.monotonic_ns.as_deref()?.parse().ok()
}

// ---------------------------------------------------------------------------
// What each class's numbers may claim
// ---------------------------------------------------------------------------

/// What the evidence lets a class's numbers say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Claim {
    /// Active, complete journal, journal and receipt agree: exact numbers.
    Exact,
    /// Degraded, or an incomplete journal: every number a lower bound.
    AtLeast,
    /// Unsupported or never started: no number at all.
    NotObserved,
    /// Observed, but there is no journal to count from here.
    NoJournal,
    /// The complete journal and the receipt disagree on the count: no number.
    Disagree,
}

impl Claim {
    /// The `bound` value of a count in `ukai.jail.summary/1`.
    fn bound(self) -> &'static str {
        match self {
            Claim::Exact => "exact",
            Claim::AtLeast => "at_least",
            Claim::NotObserved => "not_observed",
            Claim::NoJournal => "unavailable",
            Claim::Disagree => "disagree",
        }
    }

    /// Whether numbers may be printed at all.
    fn counts(self) -> bool {
        matches!(self, Claim::Exact | Claim::AtLeast)
    }

    /// `n` as this claim prints it.
    fn number(self, n: u64) -> String {
        match self {
            Claim::AtLeast => format!("at least {n}"),
            _ => n.to_string(),
        }
    }

    /// `n` as a JSON count: null unless numbers may be printed.
    fn json(self, n: u64) -> Value {
        if self.counts() { json!(n) } else { Value::Null }
    }
}

/// The receipt's view of one class, and what the summary may claim from it.
struct Class {
    name: &'static str,
    status: String,
    claim: Claim,
}

fn classify(receipt: &Value, scan: Option<&Scan>, state: JournalState) -> Vec<Class> {
    CLASSES
        .iter()
        .map(|&name| {
            let coverage = receipt.pointer(&format!("/coverage/{name}"));
            // A status this build does not know is reported as `unknown` and
            // claims nothing; a class the receipt does not mention was not
            // observed.
            const KNOWN: [&str; 4] = ["supported", "active", "degraded", "unsupported"];
            let status = match coverage.and_then(|c| c.get("status")) {
                None => "unsupported",
                Some(status) => KNOWN
                    .into_iter()
                    .find(|known| status.as_str() == Some(known))
                    .unwrap_or("unknown"),
            }
            .to_owned();
            let observed = coverage
                .and_then(|c| c.get("observed_count"))
                .and_then(Value::as_u64);
            let claim = match (status.as_str(), scan) {
                ("active" | "degraded", None) => Claim::NoJournal,
                ("active" | "degraded", Some(scan)) => {
                    let counted = scan.class_counts.get(name).copied().unwrap_or(0);
                    if name == "limits" {
                        // Hits are cgroup facts, never journal frames: the
                        // summary takes no number from the journal for them.
                        Claim::NoJournal
                    } else if status == "active"
                        && state == JournalState::Complete
                        && observed == Some(counted)
                    {
                        Claim::Exact
                    } else if state == JournalState::Complete && status == "active" {
                        // K47: a complete journal must hold exactly the
                        // results the receipt counted.
                        Claim::Disagree
                    } else if observed.is_some_and(|observed| counted > observed) {
                        // A lower bound above the receipt's own count is no
                        // bound at all.
                        Claim::Disagree
                    } else {
                        Claim::AtLeast
                    }
                }
                // `unsupported`, `supported` (never started) and anything
                // this build does not know: nothing was observed.
                _ => Claim::NotObserved,
            };
            Class {
                name,
                status,
                claim,
            }
        })
        .collect()
}

fn claim_of(classes: &[Class], name: &str) -> Claim {
    classes
        .iter()
        .find(|class| class.name == name)
        .map_or(Claim::NotObserved, |class| class.claim)
}

// ---------------------------------------------------------------------------
// The pure function
// ---------------------------------------------------------------------------

/// The summary of the attempt whose final receipt is `receipt` (parsed
/// `jail.json`) and whose journal is `journal`. Reads nothing else.
#[must_use]
pub fn summary(receipt: &Value, journal: Journal<'_>) -> Summary {
    let receipt_digest = crate::canonical::to_jcs(receipt)
        .ok()
        .map(|bytes| crate::canonical::sha256_prefixed(&bytes));
    let attempt_id = text(receipt, "/attempt_id").unwrap_or_default();
    let (scan, state) = match journal {
        Journal::Bytes(bytes) => {
            let scan = write_layout::scan(bytes, attempt_id);
            let complete = !scan.broken
                && !scan.unrecorded_hole
                && match (&scan.last_receipt_note, &receipt_digest) {
                    (Some((_, noted)), Some(digest)) => noted == digest,
                    _ => false,
                };
            let state = if complete {
                JournalState::Complete
            } else {
                JournalState::Incomplete
            };
            (Some(scan), state)
        }
        Journal::NotScanned(size) => (None, JournalState::NotScanned(size)),
        Journal::Absent => (None, JournalState::Absent),
        Journal::Unreadable => (None, JournalState::Unreadable),
        Journal::Guest => (None, JournalState::Guest),
    };
    // An intact journal whose last note names a receipt other than this one:
    // the receipt was rewritten after the journal ended without a note of
    // its own (a journal `gc` could not append to when it recorded a cleanup,
    // or a crash between its two writes; jail-v1 §13.3), so the journal is
    // not this receipt's.
    let another_receipt = state == JournalState::Incomplete
        && scan.as_ref().is_some_and(|scan| {
            !scan.broken && !scan.unrecorded_hole && scan.last_receipt_note.is_some()
        });
    let classes = classify(receipt, scan.as_ref(), state);
    let view = View {
        receipt,
        scan: scan.as_ref(),
        state,
        another_receipt,
        classes: &classes,
    };
    let mut lines = vec![view.status(), view.workspace(), view.network()];
    lines.extend(view.credentials());
    lines.extend(view.state());
    lines.push(view.evidence());
    lines.extend(view.limits());
    lines.extend(view.cleanup());
    Summary {
        attempt_id: attempt_id.to_owned(),
        receipt_digest,
        journal: state,
        lines,
        transport: None,
        overlay: None,
        next_hints: Vec::new(),
    }
}

/// A string at a JSON pointer.
fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

/// An escaped evidence string, for a terminal line: what
/// [`escape_control`] escapes, and the invisible separators and format
/// characters that would hide or fake text in a summary line.
fn shown(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in escape_control(value).chars() {
        if invisible(character) {
            let _ = write!(out, "<U+{:04X}>", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

/// Line and paragraph separators, zero-width and word-joiner characters,
/// the byte-order mark and the tag characters.
fn invisible(character: char) -> bool {
    matches!(
        character,
        '\u{2028}' | '\u{2029}' | '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}'
    )
}

/// `items`, at most [`TERMINAL_LIST`] of them, then `+N more`.
fn capped(items: Vec<String>, separator: &str) -> String {
    let more = items.len().saturating_sub(TERMINAL_LIST);
    let mut out = items
        .into_iter()
        .take(TERMINAL_LIST)
        .collect::<Vec<_>>()
        .join(separator);
    if more > 0 {
        let _ = write!(out, " +{more} more");
    }
    out
}

/// `one` for a count of 1, `many` otherwise.
fn noun<'a>(n: u64, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 { one } else { many }
}

/// A duration in milliseconds, truncated: `420ms`, `4.2s`, `3m41s`,
/// `1h02m09s`.
fn duration(ms: u128) -> String {
    let seconds = ms / 1000;
    if seconds == 0 {
        format!("{ms}ms")
    } else if seconds < 60 {
        format!("{seconds}.{}s", (ms % 1000) / 100)
    } else if seconds < 3600 {
        format!("{}m{:02}s", seconds / 60, seconds % 60)
    } else {
        format!(
            "{}h{:02}m{:02}s",
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60
        )
    }
}

/// The receipt's wall-clock span at the precision its timestamps carry.
///
/// Two stamps with milliseconds print like the journal's duration. The
/// receipt's own writer keeps whole seconds (`rfc3339_utc`), and two stamps
/// `n` whole seconds apart mean anything from just over `n - 1` to just under
/// `n + 1` seconds: `0` prints `under 1s` and `n` prints `<n>s ±1s`, never a
/// `0ms` the record cannot back (2026-11-04, the VM tier's host receipt).
fn wall_duration(created: &str, updated: &str, ms: u128) -> String {
    let millisecond = |stamp: &str| {
        stamp
            .get(19..stamp.len().saturating_sub(1))
            .and_then(|fraction| fraction.strip_prefix('.'))
            .is_some_and(|digits| digits.len() >= 3)
    };
    if millisecond(created) && millisecond(updated) {
        return duration(ms);
    }
    let whole = |stamp: &str| epoch_ms(stamp).map(|ms| ms.div_euclid(1000));
    let seconds = match (whole(created), whole(updated)) {
        (Some(start), Some(end)) => u128::try_from(end - start).unwrap_or(0),
        _ => ms / 1000,
    };
    match seconds {
        0 => "under 1s".to_owned(),
        1..60 => format!("{seconds}s ±1s"),
        _ => format!("{} ±1s", duration(seconds * 1000)),
    }
}

/// Milliseconds since the epoch of an RFC 3339 UTC timestamp as the receipt
/// writes them (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`).
fn epoch_ms(timestamp: &str) -> Option<i128> {
    let b = timestamp.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || *b.last()? != b'Z'
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i128> {
        let digits = timestamp.get(range)?;
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten()
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let millis = match &timestamp[19..timestamp.len() - 1] {
        "" => 0,
        fraction => {
            let digits = fraction.strip_prefix('.')?;
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let mut padded = digits.chars().take(3).collect::<String>();
            while padded.len() < 3 {
                padded.push('0');
            }
            padded.parse().ok()?
        }
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
}

/// The receipt and the journal scan, with what each class may claim.
struct View<'a> {
    receipt: &'a Value,
    scan: Option<&'a Scan<'a>>,
    state: JournalState,
    another_receipt: bool,
    classes: &'a [Class],
}

impl View<'_> {
    fn text(&self, pointer: &str) -> Option<&str> {
        text(self.receipt, pointer)
    }

    // -- status -------------------------------------------------------------

    fn status(&self) -> Line {
        let phase = self.text("/phase").unwrap_or("unknown");
        let mut parts = vec![if phase == "settled" {
            "settled".to_owned()
        } else {
            format!("NOT settled ({})", shown(phase))
        }];
        let kind = self.text("/outcome/kind").unwrap_or("unknown");
        let code = self
            .receipt
            .pointer("/outcome/code")
            .and_then(Value::as_u64);
        let signal = self
            .receipt
            .pointer("/outcome/signal")
            .and_then(Value::as_u64);
        let cause = self.text("/outcome/cause");
        let mut outcome = match (kind, code, signal) {
            ("exited", Some(code), _) => format!("exited {code}"),
            ("signaled", _, Some(signal)) => format!("signaled {signal}"),
            ("exec_error", ..) => "exec failed".to_owned(),
            // A refused phase already says so.
            ("refused", ..) if phase == "refused" => String::new(),
            ("refused", ..) => "refused".to_owned(),
            ("pending", ..) => "outcome pending".to_owned(),
            _ => "outcome unknown".to_owned(),
        };
        if let Some(cause) = cause {
            if !outcome.is_empty() {
                outcome.push(' ');
            }
            let _ = write!(outcome, "({})", shown(cause));
        }
        if !outcome.is_empty() {
            parts.push(outcome);
        }

        // Duration: one supervisor clock from the exec confirmation to the
        // settled receipt; without a journal, the receipt's wall clock.
        let journal_ms = self.scan.and_then(|scan| {
            let (start, end) = (scan.exec_confirmed_ns?, scan.settled_ns?);
            end.checked_sub(start).map(|ns| ns / 1_000_000)
        });
        let wall_ms = if self.scan.is_none() {
            match (
                self.text("/created_at").and_then(epoch_ms),
                self.text("/updated_at").and_then(epoch_ms),
            ) {
                (Some(start), Some(end)) if end >= start => u128::try_from(end - start).ok(),
                _ => None,
            }
        } else {
            None
        };
        if let Some(ms) = journal_ms {
            parts.push(format!("{} exec→settled", duration(ms)));
        } else if let Some(ms) = wall_ms {
            let (created, updated) = (
                self.text("/created_at").unwrap_or_default(),
                self.text("/updated_at").unwrap_or_default(),
            );
            parts.push(format!(
                "{} attempt (wall clock)",
                wall_duration(created, updated, ms)
            ));
        }

        let tree_empty = self
            .receipt
            .pointer("/lifetime/tree_empty")
            .and_then(Value::as_bool);
        let scope = self.text("/lifetime/verification_scope");
        let boundary = self.text("/lifetime/boundary");
        // J16 (jail-macos.md §4.8): native custody is verified while it
        // lasts, but no kernel ends the tree. Both custodians lost is the
        // residual; a lost guardian alone is a recorded custodian failure. Details may be absent; degrade to the plain form.
        let guardian_lost = self
            .receipt
            .pointer("/lifetime/native/details/custodians/guardian/result")
            .and_then(Value::as_str)
            == Some("lost");
        let survivors = match (tree_empty, boundary, scope) {
            (Some(true), Some("native_tree"), Some("attempt_tree")) if guardian_lost => {
                parts.push(
                    "survivors: none (verified · native custody, not kernel-bound · guardian lost)"
                        .to_owned(),
                );
                "none_verified_native_guardian_lost"
            }
            (Some(true), Some("native_tree"), Some("attempt_tree")) => {
                parts.push(
                    "survivors: none (verified · native custody, not kernel-bound)".to_owned(),
                );
                "none_verified_native"
            }
            (_, Some("native_tree"), _) => {
                parts.push("survivors: NOT verified".to_owned());
                "not_verified"
            }
            (Some(true), _, Some("registered_boundary")) => {
                parts.push("survivors: none (verified, registered cgroup only)".to_owned());
                "none_verified_registered_boundary"
            }
            (Some(true), _, Some("attempt_tree")) => {
                parts.push("survivors: none (verified)".to_owned());
                "none_verified"
            }
            _ => {
                parts.push("survivors: NOT verified".to_owned());
                "not_verified"
            }
        };

        let mut codes: Vec<&str> = Vec::new();
        for error in self
            .receipt
            .pointer("/errors")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(code) = error.get("code").and_then(Value::as_str)
                && !codes.contains(&code)
            {
                codes.push(code);
            }
        }
        if !codes.is_empty() {
            let rendered = codes
                .iter()
                .map(|code| {
                    if *code == "tree_unknown" {
                        "tree_unknown: run ukai-jail gc".to_owned()
                    } else {
                        shown(code)
                    }
                })
                .collect();
            parts.push(format!("errors: {}", capped(rendered, ", ")));
        }
        let integrity = self.text("/lifetime/integrity");
        if integrity == Some("lost") {
            parts.push("integrity lost: state retained".to_owned());
        }
        Line {
            line: "status",
            text: parts.join(" · "),
            facts: json!({
                "phase": phase,
                "outcome": kind,
                "code": code,
                "signal": signal,
                "cause": cause,
                "exec_to_settled_ms": journal_ms.map(|ms| u64::try_from(ms).unwrap_or(u64::MAX)),
                "attempt_wall_ms": wall_ms.map(|ms| u64::try_from(ms).unwrap_or(u64::MAX)),
                "survivors": survivors,
                "errors": codes,
                "integrity": integrity,
            }),
        }
    }

    // -- workspace ----------------------------------------------------------

    fn workspace(&self) -> Line {
        let write = claim_of(self.classes, "fs.write");
        let deny = claim_of(self.classes, "fs.deny");
        let observe_off = self.text("/policy/observe") == Some("off");
        let native_notify = self.text("/observer/backend") == Some("es_notify");
        let empty = Scan::default();
        let scan = self.scan.unwrap_or(&empty);
        let (opened, renamed, removed, modified) = (
            scan.paths.count(OPENED),
            scan.paths.count(RENAMED),
            scan.paths.count(REMOVED),
            scan.paths.count(MODIFIED),
        );
        let text = match write {
            Claim::NotObserved if observe_off => "not observed (pass --trace)".to_owned(),
            Claim::NotObserved => "not observed".to_owned(),
            Claim::NoJournal => self.state.missing().unwrap_or_default(),
            Claim::Disagree => "journal and receipt disagree on fs.write".to_owned(),
            Claim::Exact | Claim::AtLeast => {
                // An exact zero is a finding; a lower bound of zero says
                // nothing, so a lower bound prints only what was seen.
                let mut seen = Vec::new();
                if opened > 0 || (write == Claim::Exact && !native_notify) {
                    seen.push(format!(
                        "{} {} opened for writing",
                        write.number(opened),
                        noun(opened, "path", "paths")
                    ));
                }
                for (n, what) in [
                    (modified, "modified"),
                    (scan.paths.count(CREATED), "created"),
                    (scan.paths.count(METADATA), "with metadata changes"),
                    (renamed, "in renames"),
                    (removed, "removed"),
                ] {
                    if n > 0 {
                        seen.push(format!("{} {what}", write.number(n)));
                    }
                }
                for (how, what) in [
                    (MODIFIED, "content modified"),
                    (CREATED, "created"),
                    (METADATA, "metadata changed"),
                ] {
                    if scan.paths.root_changed(how) {
                        seen.push(format!("workspace root {what}"));
                    }
                }
                let mut text = if seen.is_empty() && native_notify && write == Claim::Exact {
                    "no in-set mutations recorded".to_owned()
                } else if seen.is_empty() {
                    "none recorded (a lower bound)".to_owned()
                } else {
                    seen.join(", ")
                };
                if scan.unnamed > 0 {
                    let _ = write!(
                        text,
                        " · {} {}",
                        write.number(scan.unnamed),
                        noun(
                            scan.unnamed,
                            "result with an unnamed path",
                            "results with unnamed paths"
                        )
                    );
                }
                text
            }
        };
        let mut text = format!("workspace: {text}");
        match deny {
            Claim::Exact | Claim::AtLeast if scan.refused > 0 => {
                let _ = write!(
                    text,
                    " · {} {}",
                    deny.number(scan.refused),
                    noun(scan.refused, "refused write", "refused writes")
                );
            }
            Claim::Disagree => {
                text.push_str(" · refused writes: journal and receipt disagree on fs.deny");
            }
            _ => {}
        }
        let paths: Vec<Value> = if write.counts() {
            scan.paths.listed(JSON_LIST)
        } else {
            Vec::new()
        };
        let omitted = if write.counts() {
            scan.paths.len().saturating_sub(JSON_LIST)
        } else {
            0
        };
        Line {
            line: "workspace",
            text,
            facts: json!({
                "bound": write.bound(),
                "opened_for_writing": write.json(opened),
                "renamed": write.json(renamed),
                "removed": write.json(removed),
                "unnamed": write.json(scan.unnamed),
                "refused": deny.json(scan.refused),
                "refused_bound": deny.bound(),
                "paths": paths,
                "omitted": omitted,
            }),
        }
    }

    // -- network ------------------------------------------------------------

    fn network(&self) -> Line {
        let mode = self.text("/applied/network/mode").unwrap_or("pending");
        let claim = claim_of(self.classes, "proxy.net");
        let resolver_refused = self
            .receipt
            .pointer("/coverage/proxy.net/resolver_refused")
            .and_then(Value::as_u64);
        let label = |destination: &Option<String>| {
            destination
                .as_deref()
                .map_or_else(|| "(no destination)".to_owned(), shown)
        };
        let empty = Scan::default();
        let scan = self.scan.unwrap_or(&empty);
        let mut allowed: Vec<(&Option<String>, &Allowed)> = scan.allowed.iter().collect();
        allowed.sort_by(|a, b| b.1.results.cmp(&a.1.results).then_with(|| a.0.cmp(b.0)));
        let mut denied_by_destination: BTreeMap<&Option<String>, u64> = BTreeMap::new();
        for ((destination, _), n) in &scan.denied {
            *denied_by_destination.entry(destination).or_insert(0) += n;
        }
        let mut denied: Vec<(&Option<String>, u64)> = denied_by_destination.into_iter().collect();
        denied.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let text = match (mode, claim) {
            ("none", _) => "none".to_owned(),
            ("host", _) => "host, not observed".to_owned(),
            ("proxy", Claim::NotObserved) => "proxy, not observed".to_owned(),
            ("proxy", Claim::NoJournal) => {
                format!("proxy, {}", self.state.missing().unwrap_or_default())
            }
            ("proxy", Claim::Disagree) => {
                "proxy, journal and receipt disagree on proxy.net".to_owned()
            }
            ("proxy", Claim::Exact | Claim::AtLeast) => {
                let mut parts = Vec::new();
                if !allowed.is_empty() {
                    let items = allowed
                        .iter()
                        .map(|(destination, entry)| {
                            let mut item =
                                format!("{} ({}", label(destination), claim.number(entry.results));
                            if entry.connect_failed > 0 {
                                let _ = write!(
                                    item,
                                    ", {} connect failed",
                                    claim.number(entry.connect_failed)
                                );
                            }
                            item.push(')');
                            item
                        })
                        .collect();
                    parts.push(format!("allowed {}", capped(items, ", ")));
                }
                if !denied.is_empty() {
                    let items = denied
                        .iter()
                        .map(|(destination, n)| {
                            format!("{} ({})", label(destination), claim.number(*n))
                        })
                        .collect();
                    parts.push(format!("denied {}", capped(items, ", ")));
                }
                if parts.is_empty() {
                    parts.push(match claim {
                        Claim::Exact => "proxy, no connections".to_owned(),
                        _ => "proxy, none recorded (a lower bound)".to_owned(),
                    });
                }
                if let Some(n) = resolver_refused {
                    parts.push(format!("{n} refused for resolver capacity, not policy"));
                }
                parts.join(" · ")
            }
            _ => "not applied".to_owned(),
        };
        let counted = mode == "proxy" && claim.counts();
        let allowed_json: Vec<Value> = if counted {
            allowed
                .iter()
                .take(JSON_LIST)
                .map(|(destination, entry)| {
                    json!({
                        "destination": destination,
                        "results": entry.results,
                        "connect_failed": entry.connect_failed,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut denied_json: Vec<(&(Option<String>, String), &u64)> = if counted {
            scan.denied.iter().collect()
        } else {
            Vec::new()
        };
        denied_json.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let omitted = if counted {
            allowed.len().saturating_sub(JSON_LIST) + denied_json.len().saturating_sub(JSON_LIST)
        } else {
            0
        };
        let denied_json: Vec<Value> = denied_json
            .into_iter()
            .take(JSON_LIST)
            .map(|((destination, reason), n)| {
                json!({"destination": destination, "reason": reason, "results": n})
            })
            .collect();
        Line {
            line: "network",
            text: format!("network: {text}"),
            facts: json!({
                "mode": mode,
                "bound": if mode == "proxy" { claim.bound() } else { "not_observed" },
                "allowed": allowed_json,
                "denied": denied_json,
                "omitted": omitted,
                "resolver_refused": resolver_refused,
            }),
        }
    }

    // -- credentials --------------------------------------------------------

    fn credentials(&self) -> Option<Line> {
        let credentials = self.receipt.pointer("/credentials")?.as_array()?;
        if credentials.is_empty() {
            return None;
        }
        let claim = claim_of(self.classes, "proxy.net");
        let empty = Scan::default();
        let scan = self.scan.unwrap_or(&empty);
        let mut parts = Vec::new();
        let mut facts = Vec::new();
        let mut vault = false;
        for credential in credentials {
            let id = credential.get("id").and_then(Value::as_str).unwrap_or("");
            let mode = credential
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let never_staged = credential.get("never_staged").and_then(Value::as_bool);
            let transitions: Vec<String> = scan.transitions.get(id).cloned().unwrap_or_default();
            let mut part = format!("{}: {}", shown(id), shown(mode));
            let (uses, uses_bound) = if mode == "vault" {
                vault = true;
                if never_staged == Some(true) {
                    part.push_str(", never staged");
                }
                let recorded = scan.uses_recorded.contains(id);
                let uses = scan.uses.get(id).copied().unwrap_or(0);
                match claim {
                    Claim::NoJournal => {
                        let _ = write!(
                            part,
                            " · uses: {}",
                            self.state.missing().unwrap_or_default()
                        );
                        (Value::Null, "unavailable")
                    }
                    Claim::NotObserved => {
                        part.push_str(" · uses not observed");
                        (Value::Null, "not_observed")
                    }
                    Claim::Disagree => {
                        part.push_str(" · uses: journal and receipt disagree on proxy.net");
                        (Value::Null, "disagree")
                    }
                    Claim::Exact | Claim::AtLeast if !recorded => {
                        // A journal whose credential notes do not say this
                        // build records uses: its silence is not a zero.
                        part.push_str(" · uses not recorded");
                        (Value::Null, "not_recorded")
                    }
                    Claim::Exact | Claim::AtLeast => {
                        // A head begun and not confirmed sent may have
                        // carried the value: the count is then a lower
                        // bound, and says how many such results there were.
                        let unconfirmed = scan.unconfirmed.get(id).copied().unwrap_or(0);
                        let claim = if unconfirmed > 0 {
                            Claim::AtLeast
                        } else {
                            claim
                        };
                        if claim == Claim::AtLeast && uses == 0 && unconfirmed == 0 {
                            part.push_str(" · uses: none recorded (a lower bound)");
                        } else {
                            let _ = write!(
                                part,
                                " · used on {} {}",
                                claim.number(uses),
                                noun(uses, "proxy result", "proxy results")
                            );
                        }
                        if unconfirmed > 0 {
                            let _ = write!(part, " (+{unconfirmed} not confirmed sent)");
                        }
                        (json!(uses), claim.bound())
                    }
                }
            } else {
                // The agent holds the value itself: there is no use to count.
                part.push_str(", staged (readable by the agent)");
                (Value::Null, "not_observed")
            };
            let notable: Vec<String> = transitions
                .iter()
                .filter(|transition| !matches!(transition.as_str(), "loaded" | "refresh_started"))
                .map(|transition| shown(transition))
                .collect();
            if !notable.is_empty() {
                let _ = write!(part, " · {}", notable.join(", "));
            }
            parts.push(part);
            let unconfirmed = if uses.is_null() {
                Value::Null
            } else {
                json!(scan.unconfirmed.get(id).copied().unwrap_or(0))
            };
            facts.push(json!({
                "id": id,
                "mode": mode,
                "never_staged": never_staged,
                "uses": uses,
                "uses_bound": uses_bound,
                "unconfirmed": unconfirmed,
                "transitions": transitions,
            }));
        }
        let count = parts.len();
        let mut text = format!(
            "{} {}",
            if count == 1 {
                "credential"
            } else {
                "credentials"
            },
            capped(parts, "; ")
        );
        // A lower bound of zero says nothing, so it is not printed.
        let silent = claim == Claim::AtLeast && scan.credential_refusals == 0;
        let refusals = if vault && claim.counts() {
            if !silent {
                let _ = write!(
                    text,
                    " · {} {}",
                    claim.number(scan.credential_refusals),
                    noun(
                        scan.credential_refusals,
                        "credential refusal",
                        "credential refusals"
                    )
                );
            }
            json!(scan.credential_refusals)
        } else {
            Value::Null
        };
        let omitted = facts.len().saturating_sub(JSON_LIST);
        facts.truncate(JSON_LIST);
        Some(Line {
            line: "credentials",
            text,
            facts: json!({
                "credentials": facts,
                "omitted": omitted,
                "refusals": refusals,
                "refusals_bound": if vault { claim.bound() } else { "not_observed" },
            }),
        })
    }

    // -- evidence -----------------------------------------------------------

    fn evidence(&self) -> Line {
        let observe = self.text("/policy/observe").unwrap_or("on");
        let mut parts = Vec::new();
        let observe_off = observe == "off";
        if observe_off {
            parts.push(
                "chokepoint mode: proxy and limits enforced; pass --trace for exec, file and connect classes"
                    .to_owned(),
            );
        } else {
            if self
                .receipt
                .pointer("/observer/attached")
                .and_then(Value::as_bool)
                == Some(false)
            {
                parts.push("observer not attached".to_owned());
            }
            let active = self
                .classes
                .iter()
                .filter(|class| class.status == "active" && class.claim != Claim::Disagree)
                .count();
            let observer_gaps = self
                .receipt
                .pointer("/observer/gaps")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let attached = self
                .receipt
                .pointer("/observer/attached")
                .and_then(Value::as_bool)
                != Some(false);
            if active == CLASSES.len()
                && self.state == JournalState::Complete
                && observer_gaps == 0
                && attached
            {
                parts.push(format!(
                    "{active}/{} classes active, no gaps",
                    CLASSES.len()
                ));
            } else {
                parts.push(format!("{active}/{} classes active", CLASSES.len()));
            }
        }
        let mut gaps = Vec::new();
        let (mut not_started, mut not_observed) = (Vec::new(), Vec::new());
        for class in self.classes {
            if observe_off && AUDIT_CLASSES.contains(&class.name) {
                continue;
            }
            match class.status.as_str() {
                "active" => {}
                "degraded" => {
                    let class_gaps: Vec<&Value> = self
                        .receipt
                        .pointer(&format!("/coverage/{}/gaps", class.name))
                        .and_then(Value::as_array)
                        .map(|gaps| gaps.iter().collect())
                        .unwrap_or_default();
                    let mut item = format!("{} degraded", class.name);
                    if let Some(first) = class_gaps.first() {
                        let reason = first.get("reason").and_then(Value::as_str).unwrap_or("?");
                        let lost = first
                            .get("lost_count")
                            .and_then(Value::as_u64)
                            .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
                        let _ = write!(item, " ({}, lost {lost}", shown(reason));
                        if class_gaps.len() > 1 {
                            let _ = write!(item, ", +{} more gaps", class_gaps.len() - 1);
                        }
                        item.push(')');
                    }
                    parts.push(item);
                    for gap in class_gaps {
                        gaps.push(json!({
                            "class": class.name,
                            "reason": gap.get("reason"),
                            "lost_count": gap.get("lost_count"),
                        }));
                    }
                }
                "supported" => not_started.push(class.name),
                _ => not_observed.push(class.name),
            }
        }
        // Classes in the same state share one item, so a refusal before any
        // observer existed stays one short line.
        for (names, state) in [(not_started, "not started"), (not_observed, "not observed")] {
            if !names.is_empty() {
                parts.push(format!("{} {state}", names.join(", ")));
            }
        }
        let disagree: Vec<&str> = self
            .classes
            .iter()
            .filter(|class| class.claim == Claim::Disagree)
            .map(|class| class.name)
            .collect();
        for class in &disagree {
            parts.push(format!("journal and receipt disagree on {class}"));
        }
        match self.state {
            JournalState::Complete => {}
            JournalState::Incomplete if self.another_receipt => {
                parts.push(
                    "journal ends on another receipt's note: counts above are lower bounds"
                        .to_owned(),
                );
            }
            JournalState::Incomplete => {
                parts.push("journal incomplete: counts above are lower bounds".to_owned());
            }
            other => parts.extend(other.missing()),
        }
        let audit_shown = !observe_off
            && self.classes.iter().any(|class| {
                AUDIT_CLASSES.contains(&class.name)
                    && matches!(class.status.as_str(), "active" | "degraded")
            });
        if audit_shown {
            parts.push("reads and file contents are not observed".to_owned());
        }
        let statuses: serde_json::Map<String, Value> = self
            .classes
            .iter()
            .map(|class| (class.name.to_owned(), json!(class.status)))
            .collect();
        Line {
            line: "evidence",
            text: format!("evidence: {}", parts.join(" · ")),
            facts: json!({
                "observe": observe,
                "evidence": self.text("/policy/evidence"),
                "attached": self.receipt.pointer("/observer/attached").and_then(Value::as_bool),
                "classes": statuses,
                "gaps": gaps,
                "disagree": disagree,
            }),
        }
    }

    // -- limits -------------------------------------------------------------

    fn limits(&self) -> Option<Line> {
        let limits = self.receipt.pointer("/applied/limits")?.as_array()?;
        let mut hit = Vec::new();
        let mut not_applied = Vec::new();
        for limit in limits {
            let key = limit.get("key").and_then(Value::as_str).unwrap_or("?");
            let requested = limit
                .get("requested")
                .and_then(Value::as_str)
                .unwrap_or("?");
            if limit.get("hit").and_then(Value::as_bool) == Some(true) {
                hit.push((key, requested));
            }
            if limit.get("applied").and_then(Value::as_bool) == Some(false) {
                not_applied.push((key, requested));
            }
        }
        if hit.is_empty() && not_applied.is_empty() {
            return None;
        }
        let render = |items: &[(&str, &str)]| {
            capped(
                items
                    .iter()
                    .map(|(key, requested)| format!("{} ({})", shown(key), shown(requested)))
                    .collect(),
                ", ",
            )
        };
        let mut parts = Vec::new();
        if !hit.is_empty() {
            parts.push(format!("hit {}", render(&hit)));
        }
        if !not_applied.is_empty() {
            parts.push(format!("not applied: {}", render(&not_applied)));
        }
        let pairs = |items: &[(&str, &str)]| -> Vec<Value> {
            items
                .iter()
                .map(|(key, requested)| json!({"key": key, "requested": requested}))
                .collect()
        };
        Some(Line {
            line: "limits",
            text: format!("limits: {}", parts.join(" · ")),
            facts: json!({"hit": pairs(&hit), "not_applied": pairs(&not_applied)}),
        })
    }

    // -- persistent vendor state (J14) ---------------------------------------

    /// J14 §4.7: what became of the persistent vendor state the snapshot
    /// asked for; the facts are the receipt's `vendor_state` values.
    fn state(&self) -> Option<Line> {
        let state = self.receipt.pointer("/vendor_state")?;
        let cleanup = self.text("/state_cleanup");
        let field = |name: &str| state.get(name).and_then(Value::as_str).map(shown);
        let text = match state.get("kind").and_then(Value::as_str) {
            Some("attempt_fallback") => {
                let holder = field("held_by").unwrap_or_else(|| "another attempt".to_owned());
                if state.get("reason").and_then(Value::as_str) == Some("unreleased") {
                    format!(
                        "state: NOT kept · this session used throwaway state because {holder} \
                         had not released the persistent state for this workspace (run ukai-jail \
                         gc)"
                    )
                } else {
                    format!(
                        "state: NOT kept · this session used throwaway state because {holder} \
                         held the persistent state for this workspace"
                    )
                }
            }
            Some("persistent") => {
                let generation = state.get("generation_end").and_then(Value::as_u64);
                let from =
                    field("inherited_from").unwrap_or_else(|| "an earlier attempt".to_owned());
                if state.get("secret_scan").and_then(Value::as_str) == Some("found") {
                    "state: quarantined: a vault credential's value was found in it".to_owned()
                } else if cleanup != Some("released") || generation.is_none() {
                    "state: release pending: run ukai-jail gc".to_owned()
                } else {
                    let generation = generation.unwrap_or(0);
                    let kept = match (
                        state.get("matches_release").and_then(Value::as_bool),
                        state.get("matches_release_reason").and_then(Value::as_str),
                    ) {
                        (Some(true), _) => format!(
                            "state: kept, generation {generation} · started from what {from} \
                             released, unchanged"
                        ),
                        (Some(false), _) => format!(
                            "state: kept, generation {generation} · CHANGED outside the jail \
                             since {from} released it"
                        ),
                        (None, Some("new_state")) => {
                            format!("state: kept, generation {generation} · new for this workspace")
                        }
                        (None, Some("state_too_large")) => format!(
                            "state: kept, generation {generation} · started from what {from} \
                             released; too large to tell whether it changed"
                        ),
                        (None, _) => format!(
                            "state: kept, generation {generation} · started from what {from} \
                             released; whether it changed is unknown (unreadable)"
                        ),
                    };
                    // §4.5: what is kept was not searched whole for the
                    // vault values (past the bound, or unreadable).
                    if state.get("secret_scan").and_then(Value::as_str) == Some("not_scanned") {
                        kept + " · NOT searched for vault values"
                    } else {
                        kept
                    }
                }
            }
            _ => return None,
        };
        Some(Line {
            line: "state",
            text,
            facts: state.clone(),
        })
    }

    // -- cleanup and protection ---------------------------------------------

    fn cleanup(&self) -> Option<Line> {
        let cleanup = self.text("/state_cleanup");
        let protection = self.text("/child_protection");
        let persistent = self
            .receipt
            .pointer("/vendor_state/kind")
            .and_then(Value::as_str)
            == Some("persistent");
        let restored = self.receipt.pointer("/applied/terminal/restored");
        let mut parts: Vec<String> = Vec::new();
        // A persistent state's pending release is the `state` line's.
        if cleanup == Some("pending") && !persistent {
            parts.push("vendor state cleanup pending: run ukai-jail gc".to_owned());
        }
        // J14 §3.6: a restore step that failed is said here; the escape
        // sequences are cosmetic and only written to a terminal.
        let failed: Vec<&str> = [
            ("foreground", "foreground"),
            ("termios", "termios"),
            ("input_flushed", "input"),
        ]
        .into_iter()
        .filter(|(field, _)| {
            restored
                .and_then(|restored| restored.get(*field))
                .and_then(Value::as_bool)
                == Some(false)
        })
        .map(|(_, name)| name)
        .collect();
        if !failed.is_empty() {
            parts.push(format!(
                "terminal not restored ({}): run reset",
                failed.join(", ")
            ));
        }
        if protection == Some("unprotected") {
            parts.push("uncontained (none): nothing above was enforced".to_owned());
        }
        if parts.is_empty() {
            return None;
        }
        let mut facts = json!({"state_cleanup": cleanup, "child_protection": protection});
        if let Some(restored) = restored.filter(|restored| !restored.is_null()) {
            facts["terminal_restored"] = restored.clone();
        }
        Some(Line {
            line: "cleanup",
            text: parts.join(" · "),
            facts,
        })
    }
}

// ---------------------------------------------------------------------------
// Reading an attempt
// ---------------------------------------------------------------------------

/// The canonical receipt of the attempt directory `attempt`: the path the
/// receipt line names.
#[must_use]
pub fn receipt_path(attempt: &Path) -> std::path::PathBuf {
    attempt.join(crate::state::RECEIPT_NAME)
}

/// Reads an attempt's canonical receipt and journal and summarizes them.
///
/// A `--vm` attempt ([`vm_attempt`]) counts only a bounded guest journal whose
/// export and final receipt note bind the verified guest receipt. The host
/// retains its own outcome, limits, cleanup and summary identity.
///
/// # Errors
/// The receipt cannot be read, is too large, or is not JSON; or a `--vm`
/// attempt's guest receipt is missing or does not match its transport
/// record.
pub fn summarize_attempt(attempt: &Path) -> Result<Summary, String> {
    use crate::journal::{Bounded, read_bounded};
    let receipt_bytes = match read_bounded(
        attempt,
        crate::state::RECEIPT_NAME,
        crate::cleanup::RECEIPT_MAX,
    ) {
        Bounded::Bytes(bytes) => bytes,
        Bounded::TooLarge(_) => return Err("the receipt exceeds its size bound".to_owned()),
        Bounded::Absent => {
            return Err(format!("{}: no receipt", receipt_path(attempt).display()));
        }
        Bounded::Unreadable(error) => return Err(error),
    };
    let receipt: Value = serde_json::from_slice(&receipt_bytes)
        .map_err(|error| format!("{}: {error}", receipt_path(attempt).display()))?;
    if let Some(summary) = vm_attempt(attempt, &receipt)? {
        return Ok(summary);
    }
    let mut out = match read_bounded(attempt, "trace.ndjson", SCAN_CAP) {
        Bounded::Bytes(bytes) => summary(&receipt, Journal::Bytes(&bytes)),
        Bounded::TooLarge(size) => summary(&receipt, Journal::NotScanned(size)),
        Bounded::Absent => summary(&receipt, Journal::Absent),
        Bounded::Unreadable(_) => summary(&receipt, Journal::Unreadable),
    };
    out.overlay = crate::overlay::load_manifest(attempt);
    out.next_hints = compute_overlay_hints(&out);
    Ok(out)
}

/// Returns the first non-credential proxy-denied host for actionable CLI hints.
#[must_use]
pub fn first_denied_host(summary: &Summary) -> Option<String> {
    let network = summary.lines.iter().find(|line| line.line == "network")?;
    let denied = network.facts.get("denied").and_then(Value::as_array)?;
    denied.iter().find_map(|entry| {
        let reason = entry.get("reason").and_then(Value::as_str).unwrap_or("");
        if reason.starts_with("credential_") {
            return None;
        }
        let dest = entry.get("destination").and_then(Value::as_str)?;
        let host = dest.strip_suffix(":443").unwrap_or(dest);
        (!host.is_empty()).then(|| shown(host))
    })
}

fn format_overlay_workspace_line(overlay: &crate::overlay::OverlayManifest) -> String {
    use crate::overlay::OverlayStatus;
    let state = match overlay.status {
        OverlayStatus::Pending => "host untouched",
        OverlayStatus::Empty => "host untouched",
        OverlayStatus::Applied => "applied",
        OverlayStatus::Discarded => "discarded",
    };
    if overlay.status == OverlayStatus::Empty {
        return format!("workspace: isolated ({state}) · no changes");
    }
    let short_digest = overlay
        .patch_sha256
        .strip_prefix("sha256:")
        .map_or(overlay.patch_sha256.as_str(), |hex| {
            &hex[..hex.len().min(12)]
        });
    let mut parts = vec![
        format!("isolated ({state})"),
        format!(
            "+{} ~{} -{}",
            overlay.added, overlay.modified, overlay.deleted
        ),
        format!("patch sha256:{short_digest}"),
    ];
    if !overlay.blocked_paths.is_empty() {
        parts.push(format!(
            "blocked (never auto-applied): {}",
            capped(
                overlay.blocked_paths.iter().map(|p| shown(p)).collect(),
                ", "
            )
        ));
    }
    if !overlay.sensitive_paths.is_empty() {
        parts.push(format!(
            "sensitive: {}",
            capped(
                overlay.sensitive_paths.iter().map(|p| shown(p)).collect(),
                ", "
            )
        ));
    }
    format!("workspace: {}", parts.join(" · "))
}

fn compute_overlay_hints(summary: &Summary) -> Vec<String> {
    let mut hints = Vec::new();
    let Some(overlay) = &summary.overlay else {
        return hints;
    };
    if overlay.status == crate::overlay::OverlayStatus::Pending {
        let id = shown(&overlay.attempt_id);
        hints.push(format!("ukai-jail diff {id}"));
        let apply_has_non_blocked = overlay.changes.iter().any(|c| !c.blocked);
        if apply_has_non_blocked {
            if overlay.sensitive_paths.is_empty() {
                hints.push(format!("ukai-jail apply {id}"));
            } else {
                hints.push(format!("ukai-jail apply --allow-sensitive {id}"));
            }
        }
        hints.push(format!("ukai-jail discard {id}"));
    }
    if let Some(host) = first_denied_host(summary) {
        hints.push(format!("ukai-jail allow host {host}"));
    }
    hints
}

// ---------------------------------------------------------------------------
// The `--vm` attempt (J18, jail-macos.md §6, K111)
// ---------------------------------------------------------------------------

/// The transport record's file in a `--vm` attempt directory (the macOS
/// `platform::macos::vm::record::TRANSPORT_FILE`, spelled here so the
/// summary reads it on every platform).
pub const VM_TRANSPORT_FILE: &str = "vm-transport.json";

/// The transport record's schema, as the host receipt's
/// `lifetime.native.details.transport` names it.
pub const VM_TRANSPORT_SCHEMA: &str = "ukai.jail.vm-transport/1";

/// The guest receipt's place beneath a `--vm` attempt directory.
const VM_GUEST_DIR: &str = "evidence";

/// The guest exports only a bounded journal, split into existing transport
/// file frames. These constants match guest.py; no workspace-file or frame
/// cap is enlarged to carry evidence.
const VM_JOURNAL_DIR: &str = "guest-journal";
const VM_JOURNAL_PART: u64 = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmJournalManifest {
    schema: String,
    guest_attempt_id: String,
    guest_receipt_sha256: String,
    state: String,
    bytes: Option<u64>,
    parts: usize,
    sha256: Option<String>,
}

/// Verify a journal export against the already verified guest receipt, before
/// a single event is counted. Missing old exports are distinct from malformed
/// new exports. All reads and directory listings share anchored descriptors.
fn vm_journal(
    attempt: &Path,
    guest: &Value,
    guest_digest: &str,
) -> Result<Option<crate::journal::Bounded>, String> {
    use crate::journal::Bounded;
    use crate::state::anchored::{Dir, Name};
    use std::io::Read as _;

    fn read(dir: &Dir, name: &str, cap: u64) -> Result<Vec<u8>, String> {
        let file = dir
            .open_read_at(
                &Name::new(name.as_bytes()).map_err(|e| e.to_string())?,
                None,
            )
            .map_err(|e| format!("guest journal {name}: {e}"))?;
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        use std::os::unix::fs::MetadataExt as _;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err("guest journal export is not one regular file".to_owned());
        }
        let mut bytes = Vec::new();
        file.take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("guest journal {name}: {e}"))?;
        if bytes.len() as u64 > cap {
            return Err("guest journal export exceeds its size bound".to_owned());
        }
        Ok(bytes)
    }

    let root = Dir::open_trusted(attempt).map_err(|e| e.to_string())?;
    let evidence = root
        .open_dir_at(&Name::new(VM_GUEST_DIR.as_bytes()).unwrap(), None)
        .map_err(|e| e.to_string())?;
    let journal = match evidence.open_dir_at(&Name::new(VM_JOURNAL_DIR.as_bytes()).unwrap(), None) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("guest journal directory: {e}")),
    };
    let manifest: VmJournalManifest =
        serde_json::from_slice(&read(&journal, "manifest.json", 4096)?)
            .map_err(|e| format!("guest journal manifest: {e}"))?;
    if manifest.schema != "ukai.vm.guest-journal/1"
        || Some(manifest.guest_attempt_id.as_str()) != text(guest, "/attempt_id")
        || manifest.guest_receipt_sha256 != guest_digest
    {
        return Err("guest journal manifest does not bind the verified guest receipt".to_owned());
    }
    let max_parts = usize::try_from(SCAN_CAP / VM_JOURNAL_PART).unwrap();
    if manifest.parts > max_parts {
        return Err("guest journal has too many parts".to_owned());
    }
    let expected: BTreeSet<Vec<u8>> = std::iter::once(b"manifest.json".to_vec())
        .chain((0..manifest.parts).map(|i| format!("{i:04}.part").into_bytes()))
        .collect();
    let listing = journal.names(max_parts + 2).map_err(|e| e.to_string())?;
    let actual: BTreeSet<Vec<u8>> = listing
        .names
        .iter()
        .map(|n| n.as_bytes().to_vec())
        .collect();
    if !listing.complete || actual != expected || actual.len() != listing.names.len() {
        return Err("guest journal parts are missing, unexpected or duplicated".to_owned());
    }
    if manifest.state != "exported" {
        if manifest.parts != 0 || manifest.sha256.is_some() {
            return Err("unavailable guest journal carries data".to_owned());
        }
        return Ok(Some(match (manifest.state.as_str(), manifest.bytes) {
            ("absent", None) => Bounded::Absent,
            ("unreadable", _) => Bounded::Unreadable("guest journal unreadable".to_owned()),
            ("not_scanned", Some(size)) if size > SCAN_CAP => Bounded::TooLarge(size),
            _ => return Err("invalid guest journal availability state".to_owned()),
        }));
    }
    let size = manifest.bytes.ok_or("guest journal has no byte count")?;
    if size > SCAN_CAP || size.div_ceil(VM_JOURNAL_PART) != manifest.parts as u64 {
        return Err("guest journal size and parts disagree".to_owned());
    }
    let mut bytes = Vec::new();
    for i in 0..manifest.parts {
        let part = read(&journal, &format!("{i:04}.part"), VM_JOURNAL_PART)?;
        let expected = (size - bytes.len() as u64).min(VM_JOURNAL_PART);
        if part.len() as u64 != expected {
            return Err("guest journal part size disagrees".to_owned());
        }
        bytes.extend_from_slice(&part);
    }
    if manifest.sha256.as_deref() != Some(sha256_hex(&bytes).as_str()) {
        return Err("guest journal digest does not match its bytes".to_owned());
    }
    Ok(Some(Bounded::Bytes(bytes)))
}

/// The summary of a `--vm` attempt, or `None` for any other attempt.
///
/// A settled `--vm` host receipt mirrors what its verified guest receipt
/// reports the guest jail applied (decision D5) and names that receipt by
/// digest (`lifetime.native.details.guest_receipt_sha256`). The summary
/// prints that host receipt, with the transport line, once the chain it
/// names holds: the transport record is present, the guest receipt
/// (`evidence/jail.json`) is present and hashes to the digest both the host
/// receipt and the record name. A broken link is an error, never a quiet
/// fallback to the mirrored claims. A host receipt that names no guest
/// receipt mirrored nothing (its guest receipt never verified, or it
/// predates D5) and is summarized as itself: it claims nothing of the
/// guest. Older records without a guest-journal export still count nothing:
/// the host journal holds none of the guest's events ([`Journal::Guest`]).
fn vm_attempt(attempt: &Path, receipt: &Value) -> Result<Option<Summary>, String> {
    use crate::journal::{Bounded, read_bounded};
    if text(receipt, "/lifetime/native/details/transport") != Some(VM_TRANSPORT_SCHEMA) {
        return Ok(None);
    }
    let Some(named) = text(receipt, "/lifetime/native/details/guest_receipt_sha256") else {
        return Ok(None);
    };
    let record = match read_bounded(attempt, VM_TRANSPORT_FILE, crate::cleanup::RECEIPT_MAX) {
        Bounded::Bytes(bytes) => serde_json::from_slice::<Value>(&bytes)
            .map_err(|error| format!("{VM_TRANSPORT_FILE}: {error}"))?,
        Bounded::Absent => {
            return Err(format!(
                "the receipt names the guest receipt {}, and {VM_TRANSPORT_FILE} is absent",
                shown(named)
            ));
        }
        Bounded::TooLarge(_) => return Err(format!("{VM_TRANSPORT_FILE} exceeds its size bound")),
        Bounded::Unreadable(error) => return Err(error),
    };
    let guest_bytes = match read_bounded(
        &attempt.join(VM_GUEST_DIR),
        crate::state::RECEIPT_NAME,
        crate::cleanup::RECEIPT_MAX,
    ) {
        Bounded::Bytes(bytes) => bytes,
        Bounded::Absent => {
            return Err(format!(
                "the receipt names a guest receipt, and {VM_GUEST_DIR}/{} is absent",
                crate::state::RECEIPT_NAME
            ));
        }
        Bounded::TooLarge(_) => return Err("the guest receipt exceeds its size bound".to_owned()),
        Bounded::Unreadable(error) => return Err(error),
    };
    let digest = sha256_hex(&guest_bytes);
    if text(&record, "/guest_receipt_sha256") != Some(digest.as_str()) {
        return Err(format!(
            "{VM_GUEST_DIR}/{} does not hash to the guest receipt {VM_TRANSPORT_FILE} names",
            crate::state::RECEIPT_NAME
        ));
    }
    if named != format!("sha256:{digest}") {
        return Err(format!(
            "{VM_GUEST_DIR}/{} does not hash to the guest receipt the receipt names ({})",
            crate::state::RECEIPT_NAME,
            shown(named)
        ));
    }
    let guest: Value = serde_json::from_slice(&guest_bytes)
        .map_err(|e| format!("the verified guest receipt is not JSON: {e}"))?;
    let exported = vm_journal(attempt, &guest, &digest)?;
    let journal = match &exported {
        None => Journal::Guest,
        Some(Bounded::Bytes(bytes)) => Journal::Bytes(bytes),
        Some(Bounded::TooLarge(size)) => Journal::NotScanned(*size),
        Some(Bounded::Absent) => Journal::Absent,
        Some(Bounded::Unreadable(_)) => Journal::Unreadable,
    };
    let guest_summary = summary(&guest, journal);
    if matches!(journal, Journal::Bytes(_)) && guest_summary.journal != JournalState::Complete {
        return Err(
            "guest journal is incomplete or does not name the verified guest receipt".to_owned(),
        );
    }
    // Host identity, outcome, state cleanup, terminal restoration and limits
    // stay the host's. Guest event counts and vault facts come only from the
    // bound guest receipt and its own complete journal, never the transport
    // journal (which has a different attempt ID and receipt digest).
    let mut lines = summary(receipt, Journal::Guest);
    lines.journal = guest_summary.journal;
    for name in ["workspace", "network", "credentials", "evidence"] {
        let replacement = guest_summary.lines.iter().find(|line| line.line == name);
        if let Some(index) = lines.lines.iter().position(|line| line.line == name) {
            if let Some(line) = replacement {
                lines.lines[index] = line.clone();
            } else {
                lines.lines.remove(index);
            }
        } else if let Some(line) = replacement {
            let index = lines
                .lines
                .iter()
                .position(|line| line.line == "network")
                .map_or(lines.lines.len(), |index| index + 1);
            lines.lines.insert(index, line.clone());
        }
    }
    lines.transport = Some(vm_transport_line(&record));
    Ok(Some(lines))
}

/// The transport line (§6: "the summary prints the guest summary plus one
/// transport line from that record"): the record's boot, image, vsock port
/// and guest receipt digest, every value escaped, so no transport fact can
/// forge a second line.
#[must_use]
pub fn vm_transport_line(record: &Value) -> String {
    let short = |pointer: &str| {
        let value = text(record, pointer).unwrap_or("?");
        shown(value.get(..16).unwrap_or(value))
    };
    format!(
        "vm: guest-reported facts in {VM_GUEST_DIR}/{} · boot {} · image {} · vsock {} · \
         receipt sha256:{}",
        crate::state::RECEIPT_NAME,
        shown(text(record, "/boot_id").unwrap_or("?")),
        short("/image/disk_sha256"),
        record
            .get("vsock_port")
            .and_then(Value::as_u64)
            .map_or_else(|| "?".to_owned(), |port| port.to_string()),
        short("/guest_receipt_sha256"),
    )
}

/// Lowercase hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod vm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// The K113 record (2026-11-03): a proxied, observed `--vm` attempt
    /// whose host receipt still said `pending` and `attached: false` (it
    /// predates decision D5).
    fn k113_recorded() -> std::path::PathBuf {
        crate::test_evidence::k113_attempt()
    }

    const FILES: [&str; 5] = [
        "jail.json",
        "trace.ndjson",
        "vm-transport.json",
        "evidence/jail.json",
        "evidence/vm-binding.json",
    ];

    /// A private copy of the K113 attempt directory, as recorded.
    fn k113() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let attempt = temp.path().join("att_ff3c80a0-0645-4e1d-b6b3-ef633fdd057d");
        for dir in [attempt.clone(), attempt.join("evidence")] {
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for file in FILES {
            std::fs::copy(k113_recorded().join(file), attempt.join(file)).unwrap();
        }
        (temp, attempt)
    }

    fn read(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The K113 attempt as a D5 supervisor settles it: the host receipt
    /// mirrors the guest receipt's groups (keeping its own terminal and a
    /// wall hit it saw itself) and names the guest receipt by digest.
    fn mirrored() -> (tempfile::TempDir, std::path::PathBuf) {
        let (temp, attempt) = k113();
        let guest_bytes = std::fs::read(attempt.join("evidence/jail.json")).unwrap();
        let guest: Value = serde_json::from_slice(&guest_bytes).unwrap();
        let mut host = read(&attempt.join("jail.json"));
        for group in ["applied", "observer", "coverage", "exec_observed"] {
            host[group] = guest[group].clone();
        }
        host["platform"]["kernel"] = guest["platform"]["kernel"].clone();
        host["platform"]["arch"] = guest["platform"]["arch"].clone();
        host["applied"]["limits"][0]["hit"] = true.into();
        let details = &mut host["lifetime"]["native"]["details"];
        details["guest_receipt"] = "evidence/jail.json".into();
        details["guest_receipt_sha256"] = format!("sha256:{}", sha256_hex(&guest_bytes)).into();
        std::fs::write(
            attempt.join("jail.json"),
            serde_json::to_vec(&host).unwrap(),
        )
        .unwrap();
        (temp, attempt)
    }

    fn line<'a>(summary: &'a Summary, name: &str) -> &'a str {
        &summary
            .lines
            .iter()
            .find(|line| line.line == name)
            .unwrap_or_else(|| panic!("no {name} line"))
            .text
    }

    /// D5 (K111): the summary of a `--vm` attempt prints its settled host
    /// receipt, which mirrors the verified guest receipt (never `pending`),
    /// and the transport line, which `tail --summary` prints too because it
    /// is the summary's.
    #[test]
    fn a_vm_attempt_summarizes_its_mirrored_receipt_with_the_transport_line() {
        let (_temp, legacy) = k113();
        let before = summarize_attempt(&legacy).unwrap();
        assert_eq!(line(&before, "network"), "network: not applied");
        assert!(line(&before, "evidence").contains("0/6 classes active"));

        let (_temp, attempt) = mirrored();
        let host = read(&attempt.join("jail.json"));
        let summary = summarize_attempt(&attempt).expect("the attempt summarizes");
        let network = line(&summary, "network");
        assert!(network.starts_with("network: proxy"), "{network}");
        assert!(
            network.contains("the guest's journal is not exported"),
            "{network}"
        );
        let evidence = line(&summary, "evidence");
        assert!(evidence.contains("6/6 classes active"), "{evidence}");
        assert!(!evidence.contains("observer not attached"), "{evidence}");
        assert_eq!(summary.journal, JournalState::Guest);
        assert_eq!(
            summary.receipt_digest,
            crate::canonical::to_jcs(&host)
                .ok()
                .map(|bytes| crate::canonical::sha256_prefixed(&bytes)),
            "the digest names the host receipt"
        );
        let terminal = summary.terminal(&attempt.join("jail.json"));
        let transport = &terminal[terminal.len() - 2];
        assert_eq!(
            transport,
            "ukai-jail: vm: guest-reported facts in evidence/jail.json · boot \
             vm-9e2e72b1-db86-4b87-8ced-8c64706b1598 · image 310cee86ccca5b5d · vsock 1024 · \
             receipt sha256:53837b58636d54bd"
        );
        assert!(terminal.last().unwrap().starts_with("ukai-jail: receipt "));
        assert!(terminal.len() <= MAX_TERMINAL_LINES, "{terminal:#?}");
        // The JSON form keeps its frozen shape: the transport line is not one
        // of its lines, and the journal reads `absent`.
        let json = summary.to_json();
        assert_eq!(json["journal"], "absent");
        assert_eq!(json["lines"].as_array().unwrap().len(), summary.lines.len());
        assert!(json.get("transport").is_none());
    }

    /// The chain the host receipt names must hold: the guest receipt hashes
    /// to the digest the transport record names, the record is there, and
    /// the host receipt names that same guest receipt. Each broken link is
    /// an error, never a quiet fallback to the mirrored claims (review
    /// X4: no record; X5: the guest receipt and the record swapped together).
    #[test]
    fn every_link_the_receipt_names_must_hold() {
        let (_temp, attempt) = mirrored();
        let guest = attempt.join("evidence/jail.json");
        let mut bytes = std::fs::read(&guest).unwrap();
        bytes.push(b' ');
        std::fs::write(&guest, &bytes).unwrap();
        let error = summarize_attempt(&attempt).unwrap_err();
        assert!(error.contains("does not hash"), "{error}");
        std::fs::remove_file(&guest).unwrap();
        let error = summarize_attempt(&attempt).unwrap_err();
        assert!(error.contains("is absent"), "{error}");

        // The transport record alone disagrees: the receipt and the guest
        // receipt still match each other.
        let (_temp, attempt) = mirrored();
        let mut record = read(&attempt.join(VM_TRANSPORT_FILE));
        record["guest_receipt_sha256"] = "0".repeat(64).into();
        std::fs::write(
            attempt.join(VM_TRANSPORT_FILE),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        let error = summarize_attempt(&attempt).unwrap_err();
        assert!(
            error.contains(&format!("the guest receipt {VM_TRANSPORT_FILE} names")),
            "{error}"
        );

        let (_temp, attempt) = mirrored();
        assert!(summarize_attempt(&attempt).is_ok());
        std::fs::remove_file(attempt.join(VM_TRANSPORT_FILE)).unwrap();
        let error = summarize_attempt(&attempt).unwrap_err();
        assert!(error.contains(VM_TRANSPORT_FILE), "{error}");
        assert!(error.contains("is absent"), "{error}");

        let (_temp, attempt) = mirrored();
        let mut forged = read(&attempt.join("evidence/jail.json"));
        forged["applied"]["network"]["allowed_hosts"] = serde_json::json!(["evil.example:443"]);
        let forged = serde_json::to_vec(&forged).unwrap();
        std::fs::write(attempt.join("evidence/jail.json"), &forged).unwrap();
        let mut record = read(&attempt.join(VM_TRANSPORT_FILE));
        record["guest_receipt_sha256"] = sha256_hex(&forged).into();
        std::fs::write(
            attempt.join(VM_TRANSPORT_FILE),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        let error = summarize_attempt(&attempt).unwrap_err();
        assert!(error.contains("the receipt names"), "{error}");
    }

    /// A `--vm` host receipt that names no guest receipt mirrored nothing
    /// (here: one that predates D5), and is summarized as itself, with no
    /// transport line: it claims nothing of the guest.
    #[test]
    fn a_receipt_that_names_no_guest_receipt_is_summarized_as_itself() {
        let (_temp, attempt) = k113();
        let summary = summarize_attempt(&attempt).unwrap();
        assert_eq!(summary.transport, None);
        assert_ne!(summary.journal, JournalState::Guest);
        assert_eq!(line(&summary, "network"), "network: not applied");
    }

    /// Only an attempt whose host receipt names the transport is a `--vm`
    /// one: a stray `vm-transport.json` beside a native receipt is ignored.
    #[test]
    fn a_transport_record_beside_a_native_receipt_is_not_read() {
        let (_temp, attempt) = mirrored();
        let mut host = read(&attempt.join("jail.json"));
        host["lifetime"]["native"]["details"]
            .as_object_mut()
            .unwrap()
            .remove("transport");
        std::fs::write(
            attempt.join("jail.json"),
            serde_json::to_vec(&host).unwrap(),
        )
        .unwrap();
        let summary = summarize_attempt(&attempt).unwrap();
        assert_eq!(summary.transport, None);
        assert_ne!(summary.journal, JournalState::Guest);
    }
}
